//! The model that `ask` sends questions to: any server that speaks the
//! OpenAI-compatible chat completions protocol, local or remote.

use std::io::Read;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::header::{HeaderValue, AUTHORIZATION, RETRY_AFTER};
use reqwest::redirect::Policy;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(15 * 60);
const ATTEMPTS: u32 = 6;
const MAX_WAIT_SECS: u64 = 60;
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_KEY_BYTES: u64 = 8 * 1024;
pub const MIN_CONTEXT_TOKENS: u64 = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    /// Base address, such as `https://api.example.com/v1`.
    pub url: String,
    pub model: String,
    /// Real context window of the model, input and output together.
    pub context_tokens: u64,
    pub max_output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<PathBuf>,
}

impl Endpoint {
    pub fn validate(&self) -> Result<(), String> {
        let url = self.address()?;
        if !(url.scheme() == "https" || url.scheme() == "http" && self.is_local()) {
            return Err(
                "the model endpoint must use https; plain http is accepted for this machine only"
                    .into(),
            );
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("the model endpoint must be a plain address, without any secret".into());
        }
        if self.model.is_empty()
            || self.model.len() > 256
            || self.model.chars().any(char::is_control)
        {
            return Err("the model name must be 1 to 256 printable characters".into());
        }
        if self.context_tokens < MIN_CONTEXT_TOKENS
            || self.max_output_tokens == 0
            || self.max_output_tokens > self.context_tokens / 2
        {
            return Err(format!(
                "the context must be at least {MIN_CONTEXT_TOKENS} tokens, and the output at most \
                 half of it"
            ));
        }
        if self.api_key_file.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err("the API key file must be an absolute path".into());
        }
        Ok(())
    }

    fn address(&self) -> Result<Url, String> {
        Url::parse(&self.url).map_err(|error| format!("invalid model endpoint: {error}"))
    }

    /// Whether what is sent there stays on this machine.
    pub fn is_local(&self) -> bool {
        let Ok(url) = self.address() else {
            return false;
        };
        let host = url.host_str().unwrap_or_default();
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    }
}

pub struct Model<'a> {
    endpoint: &'a Endpoint,
    client: Client,
    address: String,
    authorization: Option<HeaderValue>,
    /// Name of the output limit: newer services refuse the usual one.
    limit_field: std::cell::Cell<&'static str>,
}

impl<'a> Model<'a> {
    pub fn connect(endpoint: &'a Endpoint) -> Result<Self, String> {
        endpoint.validate()?;
        let authorization = endpoint.api_key_file.as_deref().map(read_key).transpose()?;
        let mut client = Client::builder()
            .timeout(TIMEOUT)
            // A redirection would send documents and the key somewhere else.
            .redirect(Policy::none())
            .user_agent("ccos-enterprise");
        if endpoint.is_local() {
            client = client.no_proxy();
        }
        Ok(Self {
            endpoint,
            client: client
                .build()
                .map_err(|error| format!("cannot prepare the connection: {error}"))?,
            address: format!("{}/chat/completions", endpoint.url.trim_end_matches('/')),
            authorization,
            limit_field: std::cell::Cell::new("max_tokens"),
        })
    }

    /// One exchange. Temporary failures are retried with increasing delays.
    pub fn complete(&self, system: &str, user: &str) -> Result<String, String> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut body = json!({
                "model": self.endpoint.model,
                "stream": false,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user}
                ]
            });
            body[self.limit_field.get()] = self.endpoint.max_output_tokens.into();
            let mut request = self.client.post(&self.address).json(&body);
            if let Some(authorization) = &self.authorization {
                request = request.header(AUTHORIZATION, authorization);
            }
            let (failure, wait) = match request.send() {
                Err(error) => (
                    format!("cannot reach the model: {}", error.without_url()),
                    None,
                ),
                Ok(response) => {
                    let status = response.status();
                    let wait = response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok());
                    let mut text = String::new();
                    let read = response.take(MAX_RESPONSE_BYTES).read_to_string(&mut text);
                    if status.is_success() && read.is_ok() {
                        return answer(&text);
                    }
                    let detail: String = text.chars().take(500).collect();
                    let failure = format!("the model answered {status}: {detail}");
                    if status == StatusCode::BAD_REQUEST
                        && self.limit_field.get() == "max_tokens"
                        && text.contains("max_completion_tokens")
                    {
                        self.limit_field.set("max_completion_tokens");
                        continue;
                    }
                    let temporary = read.is_err()
                        || status.is_server_error()
                        || status == StatusCode::TOO_MANY_REQUESTS
                        || status == StatusCode::REQUEST_TIMEOUT;
                    if !temporary {
                        return Err(failure);
                    }
                    (failure, wait)
                }
            };
            if attempt == ATTEMPTS {
                return Err(failure);
            }
            let wait = wait.unwrap_or(1 << attempt).min(MAX_WAIT_SECS);
            eprintln!("{failure}\ntrying again in {wait} s");
            std::thread::sleep(Duration::from_secs(wait));
        }
    }
}

fn answer(text: &str) -> Result<String, String> {
    let response: Value = serde_json::from_str(text)
        .map_err(|error| format!("the model sent an invalid response: {error}"))?;
    response["choices"][0]["message"]["content"]
        .as_str()
        .map(str::trim)
        .filter(|answer| !answer.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            let reason = &response["choices"][0]["finish_reason"];
            format!("the model gave no answer (reason: {reason})")
        })
}

fn read_key(path: &Path) -> Result<HeaderValue, String> {
    let failed = |error| format!("cannot read the API key file {}: {error}", path.display());
    let metadata = std::fs::metadata(path).map_err(failed)?;
    if metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "the API key file {} is accessible to other users; run `chmod 600` on it",
            path.display()
        ));
    }
    if metadata.len() > MAX_KEY_BYTES {
        return Err(format!("{} is too long for an API key", path.display()));
    }
    let key = Zeroizing::new(std::fs::read_to_string(path).map_err(failed)?);
    let header = Zeroizing::new(format!("Bearer {}", key.trim()));
    let mut value = HeaderValue::from_str(&header)
        .map_err(|_| "the API key holds characters that cannot be sent")?;
    value.set_sensitive(true);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(url: &str) -> Endpoint {
        Endpoint {
            url: url.into(),
            model: "m".into(),
            context_tokens: 8192,
            max_output_tokens: 1024,
            api_key_file: None,
        }
    }

    #[test]
    fn documents_only_travel_encrypted_or_stay_here() {
        for good in [
            "https://api.example.com/v1",
            "http://127.0.0.1:8080/v1",
            "http://localhost:11434/v1",
            "http://[::1]:1/v1",
        ] {
            endpoint(good).validate().unwrap();
        }
        for bad in [
            "http://api.example.com/v1",
            "http://localhost.example.com/v1",
            "http://192.168.1.4/v1",
            "https://user:secret@example.com/v1",
            "https://example.com/v1?key=secret",
            "ftp://example.com",
            "example.com",
        ] {
            assert!(endpoint(bad).validate().is_err(), "{bad}");
        }
        assert!(!endpoint("https://api.example.com/v1").is_local());
    }

    #[test]
    fn an_empty_answer_is_an_error() {
        let ok = r#"{"choices":[{"message":{"content":" yes "}}]}"#;
        assert_eq!(answer(ok).unwrap(), "yes");
        for bad in [
            "{}",
            "<html>",
            r#"{"choices":[{"message":{"content":""},"finish_reason":"length"}]}"#,
        ] {
            assert!(answer(bad).is_err());
        }
    }
}
