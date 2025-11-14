use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptRequest {
    pub prompt: String,
    #[serde(default)]
    pub system_context: Option<String>,
    #[serde(default)]
    pub temperature: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResponse {
    pub request_id: Uuid,
    pub decision: Decision,
    pub threat_score: f32,
    pub detected_patterns: Vec<DetectedPattern>,
    pub mitre_tactics: Vec<String>,
    pub processing_time_ms: u64,
    pub sanitized_prompt: Option<String>,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Decision {
    Allow,
    Block,
    Rewrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedPattern {
    pub pattern_type: String,
    pub confidence: f32,
    pub matched_text: String,
    pub position: usize,
    pub mitre_technique: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForwardResponse {
    pub request_id: Uuid,
    pub analysis: AnalysisResponse,
    pub llm_response: Option<String>,
    pub total_time_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsResponse {
    pub total_requests: u64,
    pub blocked: u64,
    pub allowed: u64,
    pub rewritten: u64,
    pub avg_processing_time_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ThreatMetrics {
    pub direct_injection_score: f32,
    pub indirect_injection_score: f32,
    pub context_escape_score: f32,
    pub exfiltration_score: f32,
    pub override_score: f32,
}

impl ThreatMetrics {
    pub fn total_score(&self) -> f32 {
        (self.direct_injection_score
            + self.indirect_injection_score
            + self.context_escape_score
            + self.exfiltration_score
            + self.override_score)
            .min(1.0)
    }
}