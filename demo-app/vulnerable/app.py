# Deliberately vulnerable FastAPI routes (Phase 3 Python coverage)
from fastapi import FastAPI

app = FastAPI()


@app.delete("/items/{item_id}")
def delete_item(item_id: int):
    cursor.execute(f"DELETE FROM items WHERE id = {item_id}")
    return {"deleted": item_id}
