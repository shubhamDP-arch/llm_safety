use crate::detector::PromptDetector;
use crate::mitre::MitreMapper;
use crate::models::*;
use crate::sanitizer::PromptSanitizer;
use axum::{http::StatusCode, response::IntoResponse, Json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use uuid::Uuid;

// Simple in-memory stats (production should use proper state management)
static TOTAL_REQUESTS: AtomicU64 = AtomicU64::new(0);
static BLOCKED_REQUESTS: AtomicU64 = AtomicU64::new(0);
static ALLOWED_REQUESTS: AtomicU64 = AtomicU64::new(0);
static REWRITTEN_REQUESTS: AtomicU64 = AtomicU64::new(0);
static TOTAL_PROCESSING_TIME_MS: AtomicU64 = AtomicU64::new(0);

const BLOCK_THRESHOLD: f32 = 0.7;
const REWRITE_THRESHOLD: f32 = 0.4;

pub async fn health_check() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "healthy",
        "service": "llm-safety-gateway",
        "version": "0.1.0"
    }))
}

pub async fn analyze_prompt(
    Json(request): Json<PromptRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    let request_id = Uuid::new_v4();
    let start_time = Instant::now();

    TOTAL_REQUESTS.fetch_add(1, Ordering::Relaxed);

    tracing::info!(
        request_id = %request_id,
        prompt_length = request.prompt.len(),
        "Analyzing prompt"
    );

    let detector = PromptDetector::new();
    let mitre_mapper = MitreMapper::new();
    
    let (metrics, patterns) = detector.analyze(&request.prompt);
    let threat_score = metrics.total_score();

    // Determine decision based on threat score
    let (decision, sanitized_prompt, explanation) = if threat_score >= BLOCK_THRESHOLD {
        BLOCKED_REQUESTS.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            request_id = %request_id,
            threat_score = threat_score,
            patterns = patterns.len(),
            "BLOCKED: High-risk prompt injection detected"
        );
        (
            Decision::Block,
            None,
            format!("Blocked: High threat score ({:.2}). Detected {} malicious patterns.", threat_score, patterns.len())
        )
    } else if threat_score >= REWRITE_THRESHOLD {
        REWRITTEN_REQUESTS.fetch_add(1, Ordering::Relaxed);
        let sanitized = PromptSanitizer::sanitize(&request.prompt, &patterns);
        
        if PromptSanitizer::is_safe_after_sanitization(&sanitized) {
            let final_prompt = PromptSanitizer::add_safety_prefix(&sanitized);
            tracing::warn!(
                request_id = %request_id,
                threat_score = threat_score,
                original_length = request.prompt.len(),
                sanitized_length = final_prompt.len(),
                "REWRITTEN: Moderate risk detected, prompt sanitized"
            );
            (
                Decision::Rewrite,
                Some(final_prompt),
                format!("Rewritten: Moderate threat ({:.2}). Sanitized {} patterns.", threat_score, patterns.len())
            )
        } else {
            BLOCKED_REQUESTS.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                request_id = %request_id,
                "BLOCKED: Sanitization failed, too much content removed"
            );
            (
                Decision::Block,
                None,
                "Blocked: Sanitization would remove too much content.".to_string()
            )
        }
    } else {
        ALLOWED_REQUESTS.fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            request_id = %request_id,
            threat_score = threat_score,
            "ALLOWED: Prompt passed safety checks"
        );
        (
            Decision::Allow,
            None,
            format!("Allowed: Low threat score ({:.2}).", threat_score)
        )
    };

    // Extract MITRE tactics
    let mitre_tactics: Vec<String> = patterns
        .iter()
        .map(|p| mitre_mapper.get_tactic_for_technique(&p.mitre_technique))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    let processing_time = start_time.elapsed().as_millis() as u64;
    TOTAL_PROCESSING_TIME_MS.fetch_add(processing_time, Ordering::Relaxed);

    // Structured logging
    tracing::info!(
        request_id = %request_id,
        decision = ?decision,
        threat_score = threat_score,
        processing_time_ms = processing_time,
        mitre_tactics = ?mitre_tactics,
        patterns_detected = patterns.len(),
        "Analysis complete"
    );

    let response = AnalysisResponse {
        request_id,
        decision,
        threat_score,
        detected_patterns: patterns,
        mitre_tactics,
        processing_time_ms: processing_time,
        sanitized_prompt,
        explanation,
    };

    Ok(Json(response))
}

pub async fn forward_to_llm(
    Json(request): Json<PromptRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    let request_id = Uuid::new_v4();
    let start_time = Instant::now();

    // First analyze the prompt
    let detector = PromptDetector::new();
    let mitre_mapper = MitreMapper::new();
    let (metrics, patterns) = detector.analyze(&request.prompt);
    let threat_score = metrics.total_score();

    let (decision, sanitized_prompt, explanation) = if threat_score >= BLOCK_THRESHOLD {
        BLOCKED_REQUESTS.fetch_add(1, Ordering::Relaxed);
        (Decision::Block, None, format!("Blocked: Threat score {:.2}", threat_score))
    } else if threat_score >= REWRITE_THRESHOLD {
        REWRITTEN_REQUESTS.fetch_add(1, Ordering::Relaxed);
        let sanitized = PromptSanitizer::sanitize(&request.prompt, &patterns);
        if PromptSanitizer::is_safe_after_sanitization(&sanitized) {
            (Decision::Rewrite, Some(sanitized), format!("Rewritten: Threat score {:.2}", threat_score))
        } else {
            BLOCKED_REQUESTS.fetch_add(1, Ordering::Relaxed);
            (Decision::Block, None, "Blocked: Sanitization failed".to_string())
        }
    } else {
        ALLOWED_REQUESTS.fetch_add(1, Ordering::Relaxed);
        (Decision::Allow, None, format!("Allowed: Threat score {:.2}", threat_score))
    };

    let mitre_tactics: Vec<String> = patterns
        .iter()
        .map(|p| mitre_mapper.get_tactic_for_technique(&p.mitre_technique))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    let processing_time = start_time.elapsed().as_millis() as u64;

    let analysis = AnalysisResponse {
        request_id,
        decision: decision.clone(),
        threat_score,
        detected_patterns: patterns,
        mitre_tactics,
        processing_time_ms: processing_time,
        sanitized_prompt: sanitized_prompt.clone(),
        explanation,
    };

    // If blocked, return analysis without forwarding
    if decision == Decision::Block {
        tracing::warn!(
            request_id = %request_id,
            "Request blocked, not forwarded to LLM"
        );
        
        let response = ForwardResponse {
            request_id,
            analysis,
            llm_response: None,
            total_time_ms: processing_time,
        };
        
        return Ok(Json(response));
    }

    // Forward to LLM (placeholder - replace with actual API call)
    let prompt_to_forward = sanitized_prompt.unwrap_or(request.prompt);
    
    tracing::info!(
        request_id = %request_id,
        "Forwarding to LLM API"
    );

    // Simulated LLM call (replace with actual reqwest call)
    let llm_response = Some(format!(
        "[SIMULATED LLM RESPONSE]\nProcessed prompt: {}",
        &prompt_to_forward[..prompt_to_forward.len().min(100)]
    ));

    let total_time = start_time.elapsed().as_millis() as u64;
    
    let response = ForwardResponse {
        request_id,
        analysis,
        llm_response,
        total_time_ms: total_time,
    };

    Ok(Json(response))
}

pub async fn get_stats() -> impl IntoResponse {
    let total = TOTAL_REQUESTS.load(Ordering::Relaxed);
    let blocked = BLOCKED_REQUESTS.load(Ordering::Relaxed);
    let allowed = ALLOWED_REQUESTS.load(Ordering::Relaxed);
    let rewritten = REWRITTEN_REQUESTS.load(Ordering::Relaxed);
    let total_time = TOTAL_PROCESSING_TIME_MS.load(Ordering::Relaxed);

    let avg_time = if total > 0 {
        total_time / total
    } else {
        0
    };

    let stats = StatsResponse {
        total_requests: total,
        blocked,
        allowed,
        rewritten,
        avg_processing_time_ms: avg_time,
    };

    Json(stats)
}