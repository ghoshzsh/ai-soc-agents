from fastmcp import FastMCP
import requests
import time
from datetime import datetime, timezone
from typing import Optional
from dotenv import load_dotenv
import os

load_dotenv()

mcp = FastMCP("CrowdSec-Manager")

# Configuration
CROWDSEC_URL = os.getenv("CROWDSEC_URL")
MACHINE_ID = os.getenv("MACHINE_ID")
MACHINE_PASSWORD = os.getenv("MACHINE_PASSWORD")

# State to store the JWT token
token_store = {"token": None, "expires": 0}

def get_auth_token():
    if token_store["token"] and time.time() < token_store["expires"]:
        return token_store["token"]

    payload = {"machine_id": MACHINE_ID, "password": MACHINE_PASSWORD}
    response = requests.post(f"{CROWDSEC_URL}/watchers/login", json=payload)
    
    if response.status_code == 200:
        data = response.json()
        token_store["token"] = data["token"]
        token_store["expires"] = time.time() + 3500 
        return data["token"]
    else:
        raise Exception(f"Auth Failed: {response.status_code} - {response.text}")

@mcp.tool()
def query_alerts(
    ip: Optional[str] = None, 
    scenario: Optional[str] = None, 
    has_active_decision: bool = False, 
    limit: int = 20
):
    """
    Search historical security alerts with filters.
    Args:
        ip: Filter by source IP address.
        scenario: Filter by a specific CrowdSec scenario (e.g., 'crowdsecurity/ssh-bf').
        has_decision: If True, only returns alerts that resulted in an active ban.
        limit: Max number of alerts to return (default 20).
    """
    token = get_auth_token()
    headers = {"Authorization": f"Bearer {token}"}
    
    # Build query parameters based on documentation
    params = {
        "limit": limit,
        "has_active_decision": str(has_active_decision).lower()
    }
    if ip:
        params["ip"] = ip
    if scenario:
        params["scenario"] = scenario

    response = requests.get(f"{CROWDSEC_URL}/alerts", headers=headers, params=params)
    
    if response.status_code == 200:
        return response.json()
    return f"Error: {response.status_code} - {response.text}"

@mcp.tool()
def ban_ip(
    ip: str, 
    duration: str = "4h", 
    reason: str = "AI detected malicious activity",
    scenario: str = "manual_ai_ban"
):
    """
    Apply a ban to an IP address by creating a manual alert.
    Args:
        ip: The IP address to block.
        duration: The length of the ban (e.g., '4h', '24h', '7d').
        reason: Descriptive reason for the ban.
        scenario: The scenario name to associate with this ban.
    """
    try:
        token = get_auth_token()
        headers = {"Authorization": f"Bearer {token}"}
        
        # 1. Fix the Timestamp: Must be RFC3339 for CrowdSec
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        
        # 2. Fix the Schema: Adding scenario metadata and ensuring source structure
        payload = [{
            "capacity": 1,
            "events": [],
            "events_count": 1,
            "leakspeed": "1s",
            "message": reason,
            "scenario": scenario,
            "scenario_hash": "",     # Some LAPI versions require these fields
            "scenario_version": "",
            "simulated": False,
            "machine_id": MACHINE_ID,
            "start_at": now,
            "stop_at": now,
            "source": {
                "ip": ip,
                "scope": "Ip",
                "value": ip
            },
            "decisions": [{
                "duration": duration,
                "origin": "cscli",  # Using 'cscli' ensures standard bouncers pick it up
                "reason": reason,
                "scenario": scenario,
                "scope": "Ip",
                "type": "ban",
                "value": ip
            }],
            "labels": ["type:manual_intervention", "source:ai_analyst"]
        }]
        
        url = f"{CROWDSEC_URL}/alerts"
        response = requests.post(url, headers=headers, json=payload)
        
        if response.status_code == 201:
            return f"Successfully banned {ip}. Alert ID: {response.json()}"
        return f"API Error {response.status_code}: {response.text}"
        
    except Exception as e:
        return f"Connection Error: {str(e)}"

if __name__ == "__main__":
    mcp.run()