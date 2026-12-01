"""
Test different reasoning_content values to find what the API actually accepts.
"""
import os, json, sys, httpx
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

def test_request(label, messages, extra_body=None):
    body = {
        "model": MODEL,
        "messages": messages,
        "temperature": 1.0,
        "max_tokens": 100,
    }
    if extra_body:
        body.update(extra_body)
    
    print(f"\n--- {label} ---")
    # Print what we're sending
    for i, m in enumerate(messages):
        keys = list(m.keys())
        print(f"  msg[{i}] role={m['role']}, keys={keys}")
    
    try:
        r = httpx.post(f"{BASE_URL}/chat/completions", headers=headers, json=body, timeout=30)
        if r.status_code == 200:
            data = r.json()
            content = data["choices"][0]["message"]["content"]
            print(f"  SUCCESS: {content[:80]}")
            # Check if response has reasoning_content
            msg = data["choices"][0]["message"]
            print(f"  Response keys: {list(msg.keys())}")
        else:
            data = r.json()
            print(f"  FAILED ({r.status_code}): {data.get('message', data)}")
    except Exception as e:
        print(f"  ERROR: {e}")

# Test 1: Simple message (no assistant - should work)
test_request("Simple (no assistant msg)", [
    {"role": "user", "content": "Say hello in one word."},
])

# Test 2: With assistant tool call + reasoning_content="."
test_request("reasoning_content='.'", [
    {"role": "system", "content": "You help with math."},
    {"role": "user", "content": "What is 2+2?"},
    {
        "role": "assistant",
        "content": "",
        "reasoning_content": ".",
        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "calc", "arguments": '{"x":"2+2"}'}}]
    },
    {"role": "tool", "tool_call_id": "call_1", "content": "4"},
])

# Test 3: reasoning_content with actual content
test_request("reasoning_content='Let me think about this...'", [
    {"role": "system", "content": "You help with math."},
    {"role": "user", "content": "What is 2+2?"},
    {
        "role": "assistant",
        "content": "",
        "reasoning_content": "Let me think about this calculation step by step.",
        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "calc", "arguments": '{"x":"2+2"}'}}]
    },
    {"role": "tool", "tool_call_id": "call_1", "content": "4"},
])

# Test 4: reasoning_content=null
test_request("reasoning_content=None (null)", [
    {"role": "system", "content": "You help with math."},
    {"role": "user", "content": "What is 2+2?"},
    {
        "role": "assistant",
        "content": "",
        "reasoning_content": None,
        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "calc", "arguments": '{"x":"2+2"}'}}]
    },
    {"role": "tool", "tool_call_id": "call_1", "content": "4"},
])

# Test 5: reasoning_content="" (empty string)
test_request("reasoning_content='' (empty string)", [
    {"role": "system", "content": "You help with math."},
    {"role": "user", "content": "What is 2+2?"},
    {
        "role": "assistant",
        "content": "",
        "reasoning_content": "",
        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "calc", "arguments": '{"x":"2+2"}'}}]
    },
    {"role": "tool", "tool_call_id": "call_1", "content": "4"},
])

# Test 6: Without tool_calls (just assistant content + reasoning_content)
test_request("Assistant with reasoning_content (no tool_calls)", [
    {"role": "system", "content": "You help with math."},
    {"role": "user", "content": "What is 2+2?"},
    {
        "role": "assistant",
        "content": "The answer is 4.",
        "reasoning_content": "2 plus 2 equals 4.",
    },
    {"role": "user", "content": "Thanks! What about 3+3?"},
])
