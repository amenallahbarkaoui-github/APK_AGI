"""
Systematic test of different approaches to get tool calls working with Kimi K2-5.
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

def test(label, body):
    print(f"\n--- {label} ---")
    try:
        r = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body, timeout=60)
        if r.status_code == 200:
            data = r.json()
            msg = data["choices"][0]["message"]
            print(f"  SUCCESS: {msg.get('content', '')[:100]}")
            return msg
        else:
            data = r.json()
            print(f"  FAILED ({r.status_code}): {data.get('message', str(data)[:200])}")
            return None
    except Exception as e:
        print(f"  ERROR: {e}")
        return None

# Base tool_calls assistant message (from a real API response)
base_assistant = {
    "role": "assistant",
    "content": "",
    "reasoning_content": "I need to calculate 2+2.",
    "tool_calls": [
        {
            "index": 0,
            "id": "calculator:0",
            "type": "function",
            "function": {"name": "calculator", "arguments": '{"expression": "2+2"}'}
        }
    ]
}
base_tool = {"role": "tool", "tool_call_id": "calculator:0", "content": "4"}
base_tools = [{"type": "function", "function": {"name": "calculator", "description": "calc", "parameters": {"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]}}}]

def make_body(messages, extra=None):
    b = {"model": MODEL, "messages": messages, "tools": base_tools, "temperature": 1.0, "max_tokens": 100}
    if extra:
        b.update(extra)
    return b

user_msg = {"role": "user", "content": "What is 2+2? Use calculator."}

# Test 1: Remove index from tool_calls
print("=" * 60)
a1 = {**base_assistant, "tool_calls": [{"id": "calculator:0", "type": "function", "function": {"name": "calculator", "arguments": '{"expression": "2+2"}'}}]}
test("Remove index from tool_calls", make_body([user_msg, a1, base_tool]))

# Test 2: Try reasoning_effort=off to disable thinking
test("reasoning_effort='off'", make_body([user_msg, a1, base_tool], {"reasoning_effort": "off"}))

# Test 3: Try reasoning_effort=none
test("reasoning_effort='none'", make_body([user_msg, a1, base_tool], {"reasoning_effort": "none"}))

# Test 4: Try reasoning_effort=low
test("reasoning_effort='low'", make_body([user_msg, a1, base_tool], {"reasoning_effort": "low"}))

# Test 5: reasoning_effort=disabled
test("reasoning_effort='disabled'", make_body([user_msg, a1, base_tool], {"reasoning_effort": "disabled"}))

# Test 6: thinking=false
test("thinking=false", make_body([user_msg, a1, base_tool], {"thinking": False}))

# Test 7: thinking={"type": "disabled"}
test("thinking={'type':'disabled'}", make_body([user_msg, a1, base_tool], {"thinking": {"type": "disabled"}}))

# Test 8: No tools in body
test("No tools definition in body", {"model": MODEL, "messages": [user_msg, a1, base_tool], "temperature": 1.0, "max_tokens": 100})

# Test 9: content=null instead of empty string
a9 = {**a1, "content": None}
test("content=null", make_body([user_msg, a9, base_tool]))

# Test 10: Use non-thinking model variant
test("Model: kimi-k2 (no -5)", {"model": "moonshot/kimi-k2", "messages": [user_msg, a1, base_tool], "tools": base_tools, "temperature": 1.0, "max_tokens": 100})
