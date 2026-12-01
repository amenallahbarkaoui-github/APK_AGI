import os, json, httpx
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.getenv("API_KEY")
BASE_URL = "https://api.aimlapi.com/v1"
MODEL = os.getenv("MODEL_NAME")
print(f"Testing model: {MODEL}")

headers = {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}
tools = [{"type": "function", "function": {"name": "calc", "description": "calc", "parameters": {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}}}]

# Step 1
body1 = {"model": MODEL, "messages": [{"role": "user", "content": "What is 2+2? Use the calc tool."}], "tools": tools, "temperature": 1.0, "max_tokens": 500}
r1 = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body1, timeout=60)
if r1.status_code != 200:
    print(f"Step 1 FAILED ({r1.status_code}): {r1.json().get('message', r1.text[:200])}")
    exit(1)

msg1 = r1.json()["choices"][0]["message"]
print(f"Step 1 OK - keys: {list(msg1.keys())}")
if not msg1.get("tool_calls"):
    print(f"No tool calls. Content: {msg1.get('content', '')[:150]}")
    exit(0)

tc = msg1["tool_calls"][0]
print(f"Tool call: {tc['function']['name']}({tc['function']['arguments']})")

# Step 2
clean_assistant = {"role": "assistant", "content": msg1.get("content") or "", "tool_calls": msg1["tool_calls"]}
if msg1.get("reasoning_content"):
    clean_assistant["reasoning_content"] = msg1["reasoning_content"]

body2 = {"model": MODEL, "messages": [body1["messages"][0], clean_assistant, {"role": "tool", "tool_call_id": tc["id"], "content": "4"}], "tools": tools, "temperature": 1.0, "max_tokens": 500}
r2 = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body2, timeout=60)
if r2.status_code == 200:
    print(f"Step 2 OK: {r2.json()['choices'][0]['message']['content'][:100]}")
    print("*** FULL ROUNDTRIP SUCCESS ***")
else:
    print(f"Step 2 FAILED ({r2.status_code}): {r2.json().get('message', r2.text[:200])}")
