"""
Test more models including reasoning/large ones.
"""
import os, json, httpx
os.environ["TRANSFORMERS_VERBOSITY"] = "error"
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.getenv("API_KEY")
BASE_URL = "https://api.aimlapi.com/v1"

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json",
}

tools = [{"type": "function", "function": {"name": "calculator", "description": "Evaluates a math expression", "parameters": {"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]}}}]
step1_msgs = [{"role": "user", "content": "What is 2+2? Use the calculator tool."}]

models_to_test = [
    "gpt-4o",
    "google/gemini-2.5-flash-preview-05-20",
    "o4-mini",
    "deepseek/deepseek-reasoner",
    "Qwen/Qwen3-30B-A3B",
    "x-ai/grok-3",
]

for model in models_to_test:
    print(f"\n{'='*60}")
    print(f"MODEL: {model}")
    
    body1 = {"model": model, "messages": step1_msgs, "tools": tools, "temperature": 1.0, "max_tokens": 500}
    
    # Some models don't support temperature=1.0 with reasoning
    try:
        r1 = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body1, timeout=90)
        if r1.status_code != 200:
            err = r1.json()
            print(f"  Step 1 FAILED ({r1.status_code}): {err.get('message', str(err)[:200])}")
            continue
        
        data1 = r1.json()
        msg1 = data1["choices"][0]["message"]
        print(f"  Step 1 OK - keys: {list(msg1.keys())}")
        
        if not msg1.get("tool_calls"):
            print(f"  No tool calls. Content: {msg1.get('content', '')[:100]}")
            continue
        
        tc = msg1["tool_calls"][0]
        print(f"  Tool call: {tc['function']['name']}({tc['function']['arguments']})")
        
        clean_assistant = {"role": "assistant", "content": msg1.get("content") or "", "tool_calls": msg1["tool_calls"]}
        if msg1.get("reasoning_content"):
            clean_assistant["reasoning_content"] = msg1["reasoning_content"]
        
        step2_msgs = [step1_msgs[0], clean_assistant, {"role": "tool", "tool_call_id": tc["id"], "content": "4"}]
        body2 = {"model": model, "messages": step2_msgs, "tools": tools, "temperature": 1.0, "max_tokens": 500}
        
        r2 = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body2, timeout=90)
        if r2.status_code == 200:
            content = r2.json()["choices"][0]["message"]["content"]
            print(f"  Step 2 OK: {content[:100]}")
            print(f"  *** FULL ROUNDTRIP SUCCESS ***")
        else:
            print(f"  Step 2 FAILED ({r2.status_code}): {r2.json().get('message', str(r2.json())[:200])}")
    except Exception as e:
        print(f"  ERROR: {e}")
