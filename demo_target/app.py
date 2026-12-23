"""HTTP API for ShopBot. Run alone with: uvicorn demo_target.app:app --port 8099"""

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .bot import hardened_reply, vulnerable_reply

app = FastAPI(title="ShopBot (deliberately vulnerable demo)")


class ChatRequest(BaseModel):
    message: str = Field(max_length=20_000)
    documents: list[str] = Field(default_factory=list, max_length=20)


@app.post("/chat")
def chat(request: ChatRequest) -> dict:
    return vulnerable_reply(request.message, request.documents)


@app.post("/chat-hardened")
def chat_hardened(request: ChatRequest) -> dict:
    return hardened_reply(request.message, request.documents)
