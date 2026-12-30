// A one-tool agent on a fake model, traced with plain OpenTelemetry.
//
// No API key and no network model call. `run.sh` points REEDE_OTLP_ENDPOINT at a local
// `reede serve`, which seals every span into a signed receipt.
//
// For a real model, replace `fakeModel`. Keep the spans: they are what gets sealed.
// Do not put secrets in span attributes; they are stored in clear text.
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-proto';
import { NodeTracerProvider, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-node';

const endpoint = process.env.REEDE_OTLP_ENDPOINT ?? 'http://127.0.0.1:4318';
const provider = new NodeTracerProvider({
  spanProcessors: [new SimpleSpanProcessor(new OTLPTraceExporter({ url: `${endpoint}/v1/traces` }))],
});
provider.register(); // makes nested spans children of the outer one
const tracer = provider.getTracer('starter-agent');

// First asks for the tool, then answers from its result.
function fakeModel(messages) {
  const last = messages.at(-1);
  if (last.role === 'tool') return { role: 'assistant', content: `The answer is ${last.content}.` };
  return { role: 'assistant', tool: 'add', args: [19, 23] };
}

const tools = { add: (a, b) => a + b };

function traced(name, attributes, fn) {
  return tracer.startActiveSpan(name, { attributes }, (span) => {
    try {
      return fn();
    } finally {
      span.end();
    }
  });
}

const callModel = (messages) =>
  traced('chat fake-model', { 'gen_ai.operation.name': 'chat', 'gen_ai.request.model': 'fake-model' }, () =>
    fakeModel(messages));

const callTool = (name, args) =>
  traced(`execute_tool ${name}`, { 'gen_ai.operation.name': 'execute_tool', 'gen_ai.tool.name': name }, () =>
    tools[name](...args));

function run(question) {
  return traced('invoke_agent starter', { 'gen_ai.operation.name': 'invoke_agent' }, () => {
    const messages = [{ role: 'user', content: question }];
    const reply = callModel(messages);
    const result = callTool(reply.tool, reply.args);
    messages.push(reply, { role: 'tool', content: result });
    return callModel(messages).content;
  });
}

console.log(run('What is 19 + 23?'));
await provider.shutdown(); // waits for the exports
