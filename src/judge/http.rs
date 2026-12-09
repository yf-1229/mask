//! The HTTP judge: an OpenAI-compatible chat endpoint on this machine.
//!
//! Ollama, LM Studio, llama.cpp's server and anything else that speaks
//! `POST <base>/chat/completions` works; mask names no implementation. The
//! endpoint is checked when the config is loaded (`JudgeConfig::validate`), so
//! a candidate never reaches a machine that is not this one unless a human
//! recorded that decision.
//!
//! Two properties matter more than the protocol:
//!
//! - **A judge that cannot answer is not a "reject".** A timeout, a connection
//!   error, a malformed body: all of them come back [`Verdict::Ambiguous`], and
//!   the caller masks and reports. A silent reject would be a miss.
//! - **No retries and no long waits.** One attempt, bounded by
//!   `judge.timeout_seconds` (10 s by default). Judging happens inside a
//!   command a human is waiting for.

use std::time::Duration;

use serde_json::json;

use super::{instructions, parse_answer, prompt, Candidate, Judge, Verdict};

pub struct HttpJudge {
    /// Base URL without a trailing slash (`http://127.0.0.1:11434/v1`).
    endpoint: String,
    model: Option<String>,
    timeout_seconds: f64,
}

impl HttpJudge {
    pub fn new(endpoint: String, model: Option<String>, timeout_seconds: f64) -> Self {
        HttpJudge {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            model,
            timeout_seconds,
        }
    }

    fn url(&self) -> String {
        format!("{}/chat/completions", self.endpoint)
    }

    fn body(&self, candidate: &Candidate<'_>) -> serde_json::Value {
        let mut body = json!({
            "messages": [
                {"role": "system", "content": instructions()},
                {"role": "user", "content": prompt(candidate)},
            ],
            "temperature": 0,
            "stream": false,
            "response_format": {"type": "json_object"},
        });
        if let Some(model) = &self.model {
            body["model"] = json!(model);
        }
        body
    }
}

impl Judge for HttpJudge {
    fn verdict(&self, candidate: &Candidate<'_>) -> Verdict {
        let Some(answer) = self.ask(candidate) else {
            return Verdict::Ambiguous;
        };
        parse_answer(&answer)
    }

    fn probe(&self, candidate: &Candidate<'_>) -> anyhow::Result<()> {
        match self.ask(candidate) {
            Some(_) => Ok(()),
            None => Err(anyhow::anyhow!("no answer from {}", self.url())),
        }
    }
}

impl HttpJudge {
    /// One request, one answer. `None` for every failure — the caller has no
    /// better answer than "ambiguous" either.
    fn ask(&self, candidate: &Candidate<'_>) -> Option<String> {
        crate::install_crypto_provider();
        let request = async {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs_f64(self.timeout_seconds.max(0.1)))
                .build()
                .ok()?;
            let response = client
                .post(self.url())
                .json(&self.body(candidate))
                .send()
                .await
                .ok()?;
            if !response.status().is_success() {
                return None;
            }
            let body: serde_json::Value = response.json().await.ok()?;
            body.pointer("/choices/0/message/content")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        block_on(request).flatten()
    }
}

/// Run one async request from the synchronous judging path.
///
/// The CLI already runs inside a multi-thread tokio runtime, so
/// `block_in_place` is what keeps that runtime alive while this candidate is
/// being judged. Outside a runtime (a unit test, a library embedder) a
/// throwaway current-thread runtime does the same job. Any other case — a
/// current-thread runtime this call would deadlock — answers `None`, which is
/// [`Verdict::Ambiguous`], which masks.
fn block_on<F>(future: F) -> Option<F::Output>
where
    F: std::future::Future,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                Some(tokio::task::block_in_place(|| handle.block_on(future)))
            } else {
                None
            }
        }
        Err(_) => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            Some(runtime.block_on(future))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge::Claim;
    use crate::types::EntityType;

    fn candidate<'a>(text: &'a str) -> Candidate<'a> {
        Candidate {
            text,
            kind: EntityType::Person,
            claim: Claim::LexiconName,
            context: "",
        }
    }

    #[test]
    fn the_request_is_an_openai_chat_completion() {
        let judge = HttpJudge::new(
            "http://127.0.0.1:11434/v1/".to_string(),
            Some("qwen2.5:7b".to_string()),
            10.0,
        );
        assert_eq!(judge.url(), "http://127.0.0.1:11434/v1/chat/completions");
        let body = judge.body(&candidate("山田太郎"));
        assert_eq!(body["model"], "qwen2.5:7b");
        assert_eq!(body["messages"][1]["role"], "user");
        assert!(body["messages"][1]["content"]
            .as_str()
            .expect("text")
            .contains("山田太郎"));
    }

    /// Nothing listens on port 1: the answer has to be ambiguous, not a panic
    /// and not a reject.
    #[test]
    fn an_unreachable_endpoint_is_ambiguous() {
        let judge = HttpJudge::new("http://127.0.0.1:1/v1".to_string(), None, 1.0);
        assert_eq!(judge.verdict(&candidate("山田太郎")), Verdict::Ambiguous);
    }
}
