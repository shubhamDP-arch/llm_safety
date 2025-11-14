use reqwest::Client;
use serde_json::json;
use std::time::Duration;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum GatewayError {
    #[error("HTTP request failed: {0}")]
    HttpError(#[from] reqwest::Error),
    
    #[error("Invalid response from LLM: {0}")]
    InvalidResponse(String),
    
    #[error("Timeout waiting for LLM response")]
    Timeout,
}

pub struct LLMGateway {
    client: Client,
}

impl LLMGateway {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("Failed to create HTTP client");

        Self { client }
    }

    /// Forward a sanitized prompt to the target LLM API
    pub async fn forward_prompt(
        &self,
        prompt: &str,
        target_url: &str,
    ) -> Result<serde_json::Value, GatewayError> {
        tracing::info!(
            target_url = %target_url,
            prompt_length = prompt.len(),
            "Forwarding prompt to LLM"
        );

        // Generic payload format - adjust for specific LLM APIs
        let payload = json!({
            "prompt": prompt,
            "max_tokens": 1000,
            "temperature": 0.7,
        });

        let response = self
            .client
            .post(target_url)
            .json(&payload)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(GatewayError::InvalidResponse(
                format!("HTTP {}: {}", status, body)
            ));
        }

        let json_response: serde_json::Value = response.json().await?;

        tracing::info!(
            response_size = json_response.to_string().len(),
            "Received response from LLM"
        );

        Ok(json_response)
    }

    /// Health check for the gateway
    pub async fn health_check(&self) -> bool {
        // Simple health check - can be extended
        true
    }
}

impl Default for LLMGateway {
    fn default() -> Self {
        Self::new()
    }
}