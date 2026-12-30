"""A one-tool agent on a fake model, traced with plain OpenTelemetry.

No API key and no network model call. `run.sh` points REEDE_OTLP_ENDPOINT at a local
`reede serve`, which seals every span into a signed receipt.

For a real model, replace `fake_model`. Keep the spans: they are what gets sealed.
Do not put secrets in span attributes; they are stored in clear text.
"""
import os

from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor

endpoint = os.environ.get("REEDE_OTLP_ENDPOINT", "http://127.0.0.1:4318")
provider = TracerProvider()
provider.add_span_processor(SimpleSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint}/v1/traces")))
tracer = provider.get_tracer("starter-agent")


def fake_model(messages):
    """First asks for the tool, then answers from its result."""
    if messages[-1]["role"] == "tool":
        return {"role": "assistant", "content": f"The answer is {messages[-1]['content']}."}
    return {"role": "assistant", "tool": "add", "args": (19, 23)}


def add(a, b):
    return a + b


TOOLS = {"add": add}


def call_model(messages):
    with tracer.start_as_current_span("chat fake-model") as span:
        span.set_attribute("gen_ai.operation.name", "chat")
        span.set_attribute("gen_ai.request.model", "fake-model")
        return fake_model(messages)


def call_tool(name, args):
    with tracer.start_as_current_span(f"execute_tool {name}") as span:
        span.set_attribute("gen_ai.operation.name", "execute_tool")
        span.set_attribute("gen_ai.tool.name", name)
        return TOOLS[name](*args)


def run(question):
    with tracer.start_as_current_span("invoke_agent starter") as span:
        span.set_attribute("gen_ai.operation.name", "invoke_agent")
        messages = [{"role": "user", "content": question}]
        reply = call_model(messages)
        result = call_tool(reply["tool"], reply["args"])
        messages += [reply, {"role": "tool", "content": result}]
        return call_model(messages)["content"]


if __name__ == "__main__":
    print(run("What is 19 + 23?"))
    provider.shutdown()
