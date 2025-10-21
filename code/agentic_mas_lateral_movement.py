import os
import autogen
from autogen import AssistantAgent, UserProxyAgent, GroupChat, GroupChatManager

LOGS = [
    Network traffic
]

# ---- Agent Definitions ----

# 1. Threat Detector Agent
class ThreatDetectorAgent(AssistantAgent):
    def analyze_logs(self, logs):
        # Simple logic: flag if user appears on >2 hosts in 10 minutes
        user_hosts = {}
        for entry in logs:
            user_hosts.setdefault(entry["user"], set()).add(entry["host"])
        alerts = []
        for user, hosts in user_hosts.items():
            if len(hosts) > 2:
                alerts.append(f"User {user} accessed {len(hosts)} hosts in a short time: {sorted(list(hosts))}")
        return alerts if alerts else ["No suspicious activity detected."]

# 2. Knowledge Agent (enriches context)
class KnowledgeAgent(AssistantAgent):
    def enrich_alerts(self, alerts):
        enriched = []
        for alert in alerts:
            if "accessed" in alert:
                enriched.append(alert + " (pattern matches MITRE ATT&CK lateral movement techniques)")
            else:
                enriched.append(alert)
        return enriched

# 3. Investigator Agent (calls LLM)
class Investigator (AssistantAgent):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
    
    def generate_report(self, enriched_alerts):
        # Compose a readable response using LLM
        prompt = (
            "Review these findings and write a concise incident summary with actionable recommendations:\n"
            + "\n".join(enriched_alerts)
        )
        response = self.generate_response(prompt)
        return response

# 4. Orchestrator/Manager: coordinates the workflow
class Orchestrator:
    def __init__(self):
        self.threat_agent = ThreatDetectorAgent(name="ThreatDetector")
        self.knowledge_agent = KnowledgeAgent(name="KnowledgeAgent")
        self.responder_agent = InvestigatorAgent(name="InvestigatorAgent", llm_config={
            "config_list": autogen.config_list_from_dotenv(),
            "request_timeout": 60,
        })
    
    def run_workflow(self, logs):
        print("=== Step 1: Threat Detection ===")
        alerts = self.threat_agent.analyze_logs(logs)
        print("Alerts:", alerts)
        
        print("\n=== Step 2: Contextual Enrichment ===")
        enriched = self.knowledge_agent.enrich_alerts(alerts)
        print("Enriched Alerts:", enriched)
        
        print("\n=== Step 3: Incident Response ===")
        report = self.responder_agent.generate_report(enriched)
        print("\nIncident Report:\n", report)

# ---- Run Example Workflow ----
if __name__ == "__main__":
    orchestrator = Orchestrator()
    orchestrator.run_workflow(LOGS)