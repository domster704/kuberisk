"""Kubernetes API client tests using a local aiohttp server."""

import aiohttp
from aiohttp import web

from kuberisk.runtime.kube import Kube


async def test_kube_reads_token_for_every_request(aiohttp_server, tmp_path) -> None:
    authorizations = []

    async def handler(request: web.Request) -> web.Response:
        authorizations.append(request.headers["Authorization"])
        return web.json_response({"metadata": {}, "items": []})

    server = await aiohttp_server(
        routes=[("GET", "/api/v1/pods", handler)],
    )
    token_file = tmp_path / "token"
    token_file.write_text("first-token", encoding="utf-8")

    async with aiohttp.ClientSession() as session:
        async with Kube(
            base_url=str(server.make_url("/")),
            token_file=token_file,
            session=session,
        ) as kube:
            assert await kube.get("/api/v1/pods") == {"metadata": {}, "items": []}
            token_file.write_text("rotated-token", encoding="utf-8")
            assert await kube.get("/api/v1/pods") == {"metadata": {}, "items": []}

    assert authorizations == ["Bearer first-token", "Bearer rotated-token"]


async def test_kube_list_follows_continue_token(aiohttp_server, tmp_path) -> None:
    requested_tokens = []

    async def handler(request: web.Request) -> web.Response:
        token = request.query.get("continue", "")
        requested_tokens.append(token)

        if token:
            return web.json_response({"items": [{"metadata": {"name": "second"}}], "metadata": {}})

        return web.json_response(
            {
                "items": [{"metadata": {"name": "first"}}],
                "metadata": {"continue": "next-page"},
            }
        )

    server = await aiohttp_server(routes=[("GET", "/api/v1/pods", handler)])
    token_file = tmp_path / "token"
    token_file.write_text("test-token", encoding="utf-8")

    async with aiohttp.ClientSession() as session:
        async with Kube(
            base_url=str(server.make_url("/")),
            token_file=token_file,
            session=session,
        ) as kube:
            result = await kube.list("/api/v1/pods", labelSelector="app=test")

    assert [item["metadata"]["name"] for item in result] == ["first", "second"]
    assert requested_tokens == ["", "next-page"]


async def test_kube_handles_not_found_conflict_and_delete_precondition(
    aiohttp_server,
    tmp_path,
) -> None:
    deleted = []

    async def missing(_: web.Request) -> web.Response:
        return web.Response(status=404)

    async def conflict(_: web.Request) -> web.Response:
        return web.Response(status=409)

    async def delete(request: web.Request) -> web.Response:
        deleted.append(await request.json())
        return web.Response(status=200)

    server = await aiohttp_server(
        routes=[
            ("GET", "/api/v1/missing", missing),
            ("POST", "/apis/cilium.io/v2/policies", conflict),
            ("DELETE", "/apis/cilium.io/v2/policies/policy", delete),
        ],
    )
    token_file = tmp_path / "token"
    token_file.write_text("test-token", encoding="utf-8")

    async with aiohttp.ClientSession() as session:
        async with Kube(
            base_url=str(server.make_url("/")),
            token_file=token_file,
            session=session,
        ) as kube:
            assert await kube.get("/api/v1/missing") is None
            assert not await kube.create(
                "/apis/cilium.io/v2/policies",
                {"kind": "CiliumNetworkPolicy"},
            )
            await kube.delete("/apis/cilium.io/v2/policies/policy", "expected-uid")

    assert deleted == [
        {
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "preconditions": {"uid": "expected-uid"},
        }
    ]
