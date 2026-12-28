"""Clean API without links: only its OpenAPI document leads the scan to the operations."""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()


class Item(BaseModel):
    name: str
    price: float


@app.get("/")
def root():
    return {"status": "ok"}


@app.get("/items/{item_id}")
def read(item_id: int, q: str = ""):
    if item_id > 1000:
        raise HTTPException(status_code=404)
    return {"id": item_id, "length": len(q)}


@app.post("/items")
def create(item: Item):
    return {"length": len(item.name), "price": item.price}
