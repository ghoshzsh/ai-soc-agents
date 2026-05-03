import asyncio
import os
from langchain_nvidia_ai_endpoints import ChatNVIDIA
from langgraph.prebuilt import create_react_agent
from mcp.client.stdio import stdio_client, StdioServerParameters
from langchain_mcp_adapters.tools import load_mcp_tools
from mcp.client.streamable_http import streamablehttp_client
from dotenv import load_dotenv
import httpx

def create_httpx_client(**kwargs):
    return httpx.AsyncClient(verify=False, **kwargs)

# --- 1. LLM Configuration (OpenRouter) ---
# Make sure to set your OPENROUTER_API_KEY in your environment variables
# export OPENROUTER_API_KEY="sk-or-v1-..."
load_dotenv()
llm = ChatNVIDIA(
    model="nvidia/nemotron-3-nano-30b-a3b",
    temperature=0,
    base_url=os.getenv("NVIDIA_ENDPOINT"),
    nvidia_api_key=os.getenv("NVIDIA_API_KEY"),
)

# --- 2. MCP Server Configurations ---
# Adjust the paths to point to where your scripts live

crowdsec_server = StdioServerParameters(
    command="python",
    # Point this to your FastMCP CrowdSec script from earlier
    args=["server.py"] 
)

async def run_soc_analyst():
    print("Initializing SOC Analyst Agent...")
    
    # --- 3. Connect to both MCP Servers ---
    async with streamablehttp_client(os.getenv("SPLUNK_ENDPOINT"), headers={"Authorization": f"Bearer {os.getenv('SPLUNK_TOKEN')}"},httpx_client_factory=create_httpx_client) as (splunk_read, splunk_write, _), \
               stdio_client(crowdsec_server) as (cs_read, cs_write):
        
        from mcp.client.session import ClientSession
        
        async with ClientSession(splunk_read, splunk_write) as splunk_session, \
                   ClientSession(cs_read, cs_write) as cs_session:
            
            await splunk_session.initialize()
            await cs_session.initialize()
            
            # --- 4. Load Tools ---
            print("Loading tools from Splunk and CrowdSec...")
            splunk_tools = await load_mcp_tools(splunk_session)
            cs_tools = await load_mcp_tools(cs_session)
            
            all_tools = splunk_tools + cs_tools
            
            # --- 5. Create the LangGraph Agent ---
            system_prompt = """
            You are an autonomous SOC Analyst for a home lab running Proxmox, Nginx, Nextcloud, and Vaultwarden.
            You have access to Splunk (to search logs via 'splunk_run_query') and CrowdSec (to check and ban IPs).
            
            When asked to investigate:
            1. Use Splunk to find IPs causing excessive 403/404 errors or failed logins.
            2. If you find a suspicious IP, check CrowdSec to see if it is already banned.
            3. If it is NOT banned, ban it using CrowdSec for 4 hours and provide a summary.
            """
            
            agent = create_react_agent(llm, tools=all_tools, prompt=system_prompt)
            
            # --- 6. Execute a Mission ---
            mission = "Look in the nginx logs in Splunk for the last 24 hours. Are there any IPs that got more than 50 '403 Forbidden' errors? If so, deal with them."
            
            print(f"\n--- Mission: {mission} ---\n")
            
            # Stream the agent's thoughts and actions
            async for event in agent.astream({"messages": [("user", mission)]}):
                for key, value in event.items():
                    if key == "agent":
                        print(f"🧠 Agent Thought: {value['messages'][-1].content}")
                    elif key == "tools":
                        print(f"🔧 Tool Execution Result: {value['messages'][-1].content}")

if __name__ == "__main__":
    asyncio.run(run_soc_analyst())