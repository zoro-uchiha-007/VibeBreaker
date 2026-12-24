# Fixed FastAPI routes (tricky safe case: Depends auth + parameterized SQL)
from fastapi import Depends, FastAPI

app = FastAPI()


@app.delete("/items/{item_id}")
def delete_item(item_id: int, current_user=Depends(get_current_user)):
    cursor.execute("DELETE FROM items WHERE id = ? AND user_id = ?", (item_id, current_user.id))
    return {"deleted": item_id}
