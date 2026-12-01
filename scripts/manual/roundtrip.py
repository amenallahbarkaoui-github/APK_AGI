"""
Test if Kimi K2-5 returns tool calls properly through aimlapi.com,
and what the response looks like.
"""
import os, json, httpx
os.environ["TRANSFORMERS_VERBOSITY"] = "error"
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.getenv("API_KEY")
BASE_URL = "https://api.aimlapi.com/v1"
MODEL = "moonshot/kimi-k2-5"

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json",
}

# Step 1: Make a call with tools that should trigger a tool call
print("=== STEP 1: Initial call with tools ===")
body1 = {
    "model": MODEL,
    "messages": [
        {"role": "user", "content": "What is 2+2? Use the calculator tool."},
    ],
    "tools": [
        {
            "type": "function",
            "function": {
                "name": "calculator",
                "description": "Evaluates a math expression",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "expression": {"type": "string", "description": "The math expression to evaluate"}
                    },
                    "required": ["expression"]
                }
            }
        }
    ],
    "temperature": 1.0,
    "max_tokens": 1000,
}

r1 = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body1, timeout=60)
print(f"Status: {r1.status_code}")

if r1.status_code == 200:
    data1 = r1.json()
    assistant_msg = data1["choices"][0]["message"]
    print(f"Response message keys: {list(assistant_msg.keys())}")
    print(f"Full response message:")
    print(json.dumps(assistant_msg, indent=2))
    
    # Step 2: Send back the EXACT response as the assistant message
    if assistant_msg.get("tool_calls"):
        print("\n=== STEP 2: Send back the EXACT assistant response ===")
        
        # Build the follow-up with exact response format
        messages2 = [
            {"role": "user", "content": "What is 2+2? Use the calculator tool."},
            assistant_msg,  # EXACT response from API
            {
                "role": "tool",
                "tool_call_id": assistant_msg["tool_calls"][0]["id"],
                "content": "4"
            },
        ]
        
        print("Messages being sent:")
        for i, m in enumerate(messages2):
            print(f"  [{i}] role={m['role']}, keys={list(m.keys())}")
        
        body2 = {
            "model": MODEL,
            "messages": messages2,
            "tools": body1["tools"],
            "temperature": 1.0,
            "max_tokens": 1000,
        }
        
        # Print exact JSON being sent
        print(f"\nExact JSON body:")
        print(json.dumps(body2, indent=2)[:2000])
        
        r2 = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body2, timeout=60)
        print(f"\nStatus: {r2.status_code}")
        if r2.status_code == 200:
            data2 = r2.json()
            print(f"SUCCESS: {data2['choices'][0]['message']['content'][:200]}")
        else:
            print(f"FAILED: {r2.json()}")
    else:
        print("No tool calls in response!")
        print(f"Content: {assistant_msg.get('content', '')[:200]}")
else:
    print(f"FAILED: {r1.json()}")
