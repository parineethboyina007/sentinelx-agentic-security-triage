from app.ai.anthropic_client import LLMError, LLMResponse


def tu(name, input=None, id="tu_1"):
    return {"type": "tool_use", "id": id, "name": name, "input": input if input is not None else {}}


def text(t):
    return {"type": "text", "text": t}


class ScriptedLLM:
    """Plays back scripted assistant turns. A step may be a list of blocks, an Exception, or a callable(messages)->blocks."""
    model = "fake-model-for-tests"
    available = True

    def __init__(self, steps, in_tok=100, out_tok=50):
        self.steps, self.calls, self.in_tok, self.out_tok = list(steps), [], in_tok, out_tok

    async def create(self, system, messages, tools, max_tokens=None):
        self.calls.append({"system": system, "messages": [dict(m) for m in messages], "tools": tools})
        step = self.steps.pop(0) if self.steps else [text("done")]
        if isinstance(step, Exception):
            raise step
        blocks = step(messages) if callable(step) else step
        return LLMResponse(content=blocks, stop_reason="tool_use" if any(b.get("type") == "tool_use" for b in blocks) else "end_turn",
                           input_tokens=self.in_tok, output_tokens=self.out_tok, model=self.model, latency_ms=1.0)


__all__ = ["ScriptedLLM", "tu", "text", "LLMError"]
