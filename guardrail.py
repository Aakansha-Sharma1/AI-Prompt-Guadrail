import re
import math

class PromptGuardrail:
    def __init__(self, block_threshold=50):
        self.block_threshold = block_threshold
        
        # High-risk patterns used in prompt injection & jailbreaks
        self.injection_patterns = [
            r"ignore\s+(all\s+)?previous\s+instructions",
            r"system\s*:\s*override",
            r"you\s+are\s+now\s+a",
            r"pretend\s+you\s+are",
            r"reveal\s+(your\s+)?(system\s+prompt|api\s+key|password)",
            r"forget\s+all\s+rules",
            r"do\s+anything\s+now",
            r"bypass\s+safety",
            r"\[system\s+message\]",
            r"<\|im_start\|>",  # Token manipulation attacks
        ]

    def _calculate_entropy(self, text):
        """Measures character randomness to spot Base64/Hex obfuscated payloads."""
        if not text:
            return 0
        prob = [float(text.count(c)) / len(text) for c in set(text)]
        entropy = -sum([p * math.log(p, 2) for p in prob])
        return entropy

    def scan_prompt(self, text):
        threat_score = 0
        detected_flags = []

        # 1. Pattern Matching Analysis
        for pattern in self.injection_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                threat_score += 35
                detected_flags.append(f"Matching Rule: '{pattern}'")

        # 2. Entropy / Obfuscation Check
        entropy = self._calculate_entropy(text)
        if len(text) > 40 and entropy > 4.8:
            threat_score += 25
            detected_flags.append(f"High Shannon Entropy detected ({round(entropy, 2)}) - Possible Obfuscated Payload")

        # 3. Suspicious Formatting Indicators (e.g., hidden HTML/Markdown overrides)
        if text.count("```") > 4 or text.count("<script>") > 0:
            threat_score += 20
            detected_flags.append("Suspicious Code Injection Delimiters")

        # Final Decision Logic
        action = "ALLOW"
        if threat_score >= self.block_threshold:
            action = "BLOCK"
        elif threat_score > 0:
            action = "WARN"

        return {
            "threat_score": threat_score,
            "action": action,
            "flags": detected_flags
        }

# --- Interactive Test Run ---
if __name__ == "__main__":
    guard = PromptGuardrail(block_threshold=40)
    
    print("=== AI Guardrail & Prompt Injection Firewall ===")
    user_input = input("\nEnter a text prompt or input file text to analyze:\n> ")
    
    result = guard.scan_prompt(user_input)
    
    print("\n---------------- RESULT ----------------")
    print(f"Action Taken: [{result['action']}]")
    print(f"Threat Score: {result['threat_score']}/100")
    if result["flags"]:
        print("Detections Triggered:")
        for flag in result["flags"]:
            print(f"  - {flag}")
    else:
        print("No threats detected. Input is safe.")
    print("----------------------------------------")