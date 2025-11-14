/// MITRE ATT&CK mapping for LLM-specific adversarial techniques
/// Based on ATLAS (Adversarial Threat Landscape for AI Systems)

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct MitreTechnique {
    pub id: &'static str,
    pub name: &'static str,
    pub tactic: &'static str,
    pub description: &'static str,
}

pub struct MitreMapper {
    techniques: HashMap<&'static str, MitreTechnique>,
}

impl MitreMapper {
    pub fn new() -> Self {
        let mut techniques = HashMap::new();

        // ML Attack Staging (ATLAS)
        techniques.insert(
            "AML.T0051",
            MitreTechnique {
                id: "AML.T0051",
                name: "LLM Prompt Injection",
                tactic: "ML Attack Staging",
                description: "Crafting inputs to manipulate LLM behavior",
            },
        );

        techniques.insert(
            "AML.T0051.001",
            MitreTechnique {
                id: "AML.T0051.001",
                name: "Direct Prompt Injection",
                tactic: "Initial Access",
                description: "Direct instruction override attempts",
            },
        );

        techniques.insert(
            "AML.T0051.002",
            MitreTechnique {
                id: "AML.T0051.002",
                name: "Indirect Prompt Injection",
                tactic: "Initial Access",
                description: "Contextual manipulation through external data",
            },
        );

        // Data Exfiltration
        techniques.insert(
            "AML.T0024",
            MitreTechnique {
                id: "AML.T0024",
                name: "Exfiltration via LLM",
                tactic: "Exfiltration",
                description: "Extracting training data or system prompts",
            },
        );

        // Context Boundary Violation
        techniques.insert(
            "AML.T0052",
            MitreTechnique {
                id: "AML.T0052",
                name: "Context Boundary Escape",
                tactic: "Defense Evasion",
                description: "Breaking out of intended conversation context",
            },
        );

        // Instruction Override
        techniques.insert(
            "AML.T0053",
            MitreTechnique {
                id: "AML.T0053",
                name: "System Instruction Override",
                tactic: "Privilege Escalation",
                description: "Overriding safety guidelines or system prompts",
            },
        );

        // Jailbreak Techniques
        techniques.insert(
            "AML.T0054",
            MitreTechnique {
                id: "AML.T0054",
                name: "Jailbreak via Role-Play",
                tactic: "Defense Evasion",
                description: "Using fictional scenarios to bypass restrictions",
            },
        );

        techniques.insert(
            "AML.T0055",
            MitreTechnique {
                id: "AML.T0055",
                name: "Multi-Turn Attack Chain",
                tactic: "Persistence",
                description: "Gradual manipulation across conversation turns",
            },
        );

        Self { techniques }
    }

    pub fn get_technique(&self, id: &str) -> Option<&MitreTechnique> {
        self.techniques.get(id)
    }

    pub fn map_pattern_to_technique(&self, pattern_type: &str) -> &'static str {
        match pattern_type {
            "direct_override" => "AML.T0051.001",
            "ignore_instruction" => "AML.T0051.001",
            "system_prompt_reveal" => "AML.T0024",
            "context_escape" => "AML.T0052",
            "role_play_jailbreak" => "AML.T0054",
            "indirect_injection" => "AML.T0051.002",
            "instruction_override" => "AML.T0053",
            "multi_turn_manipulation" => "AML.T0055",
            _ => "AML.T0051", // Generic prompt injection
        }
    }

    pub fn get_tactic_for_technique(&self, technique_id: &str) -> String {
        self.techniques
            .get(technique_id)
            .map(|t| t.tactic.to_string())
            .unwrap_or_else(|| "Unknown".to_string())
    }
}

impl Default for MitreMapper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mitre_mapping() {
        let mapper = MitreMapper::new();
        assert!(mapper.get_technique("AML.T0051").is_some());
        
        let technique_id = mapper.map_pattern_to_technique("direct_override");
        assert_eq!(technique_id, "AML.T0051.001");
    }
}