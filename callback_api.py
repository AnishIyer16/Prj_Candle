from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

api = FastAPI(title="HDFC Callback API")


@api.get("/hdfc/callback")
async def hdfc_callback(request: Request):
    params = dict(request.query_params)
    return JSONResponse({
        "received": True,
        "type": "callback",
        "params": params,
    })


@api.post("/hdfc/postback")
async def hdfc_postback(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {"raw": (await request.body()).decode("utf-8", errors="ignore")}

    return JSONResponse({
        "received": True,
        "type": "postback",
        "body": body,
    })