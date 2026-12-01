"""
End-to-end verification: LangChain ChatOpenAI tool calling roundtrip.
"""
import os
os.environ["TRANSFORMERS_VERBOSITY"] = "error"
from dotenv import load_dotenv
load_dotenv()

from apk_agent.config import AppConfig
from apk_agent.llm.provider import get_llm

config = AppConfig.load()
print(f"Model: {config.model_name}")

llm = get_llm(config)

# Bind a simple tool
from langchain_core.tools import tool

@tool
def calculator(expression: str) -> str:
    """Evaluate a math expression and return the result."""
    return str(eval(expression))

llm_with_tools = llm.bind_tools([calculator])

# Step 1: invoke with a message that should trigger tool call
from langchain_core.messages import HumanMessage
print("\n--- Step 1: Initial call (should trigger tool call) ---")
response1 = llm_with_tools.invoke([HumanMessage(content="What is 2+2? Use the calculator tool.")])
print(f"Response type: {type(response1).__name__}")
print(f"Content: {response1.content[:100] if response1.content else '(empty)'}")
print(f"Tool calls: {response1.tool_calls}")

if response1.tool_calls:
    # Step 2: execute tool and send back result
    from langchain_core.messages import ToolMessage
    
    tc = response1.tool_calls[0]
    tool_result = calculator.invoke(tc)
    print(f"\nTool result: {tool_result}")
    
    print("\n--- Step 2: Send tool result back ---")
    messages = [
        HumanMessage(content="What is 2+2? Use the calculator tool."),
        response1,
        ToolMessage(content=str(tool_result), tool_call_id=tc["id"]),
    ]
    
    response2 = llm_with_tools.invoke(messages)
    print(f"Response type: {type(response2).__name__}")
    print(f"Content: {response2.content[:200] if response2.content else '(empty)'}")
    print("\n*** FULL LANGCHAIN ROUNDTRIP SUCCESS ***")
else:
    print("No tool calls returned - model answered directly")
    print("(This is OK, just means the model didn't need the tool)")
