"""
Full end-to-end test: make a REAL API call with assistant tool_calls message
to verify reasoning_content injection works.
"""
import os, json, sys
os.environ["TRANSFORMERS_VERBOSITY"] = "error"
from dotenv import load_dotenv
load_dotenv()

from apk_agent.config import AppConfig
from apk_agent.llm.provider import get_llm

config = AppConfig.load()
llm = get_llm(config)

# Verify our patched client is installed
httpx_client = llm.client._client._client
print(f"httpx client type: {type(httpx_client).__name__}")

# Now let's make a REAL API call with messages that include an assistant tool_calls msg
from openai.types.chat import ChatCompletionMessage, ChatCompletionMessageToolCall
from openai.types.chat.chat_completion_message_tool_call import Function

# Build messages like LangChain does
messages = [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "What is 2+2?"},
    {
        "role": "assistant",
        "content": "",
        "tool_calls": [
            {
                "id": "call_abc123",
                "type": "function",
                "function": {
                    "name": "calculator",
                    "arguments": '{"expression": "2+2"}'
                }
            }
        ]
    },
    {
        "role": "tool",
        "tool_call_id": "call_abc123",
        "content": "4"
    },
]

print("\n--- Sending messages with assistant tool_calls ---")
print("Messages being sent:")
for i, m in enumerate(messages):
    print(f"  [{i}] role={m['role']}, has_reasoning_content={'reasoning_content' in m}")

# Use the OpenAI client directly (same path as LangChain)
try:
    response = llm.client._client.chat.completions.create(
        model=config.model_name,
        messages=messages,
        temperature=1.0,
        max_tokens=100,
    )
    print(f"\nSUCCESS! Response: {response.choices[0].message.content[:100]}")
except Exception as e:
    print(f"\nFAILED: {e}")
    # Check stderr for our debug output
    import traceback
    traceback.print_exc()
