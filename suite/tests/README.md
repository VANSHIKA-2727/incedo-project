# Suite integration tests

These tests support the original three problem statements by verifying the added routing/security boundary. They do not replace project-level numerical, scanner, agent or report tests.

| File | Category and purpose | Scenarios and expected result | Command | Prerequisites / execution |
|---|---|---|---|---|
| `test_gateway.py` | Gateway routing, privacy and deployment boundary | Home stays lazy; targets are fixed; hashed library assets share an immutable cache URL while pages remain no-store; unknown routes/oversized uploads fail; private authentication and public anonymous access are distinguished; WebSocket origins and untrusted hosts are checked; external bind/invalid public origins are refused; credentials/hop-by-hop/spoofed forwarded headers never reach apps | `network-ai-analytics/.venv/bin/python -m unittest discover -s suite/tests -v` from repository root | Real ASGI TestClient and guards with synthetic environment/auth values; no live upstream, provider, scanner or probe |

Run `network-ai-analytics/.venv/bin/python suite/verify_local.py` while the suite is running on localhost:8620 for **real HTTP/WebSocket acceptance**: synthetic CSV upload, actual C analysis, CSV/PDF download and rejection of a Telecom upload session by Network. It requires all project environments and the compiled Telecom CLI. It does not test native browser paint or save-to-disk.

`test_hosted.py` validates the hosted resource boundary with synthetic processes and mocked health responses: inactive/background requests cannot launch a process, explicit switches clean up the owned process, and gateway credentials are not inherited. Run with the suite unittest command above; no provider or scanner is called. This supports all three problem statements through reliable hosted isolation.

`test_render_start.py` verifies that the Render entrypoint defaults to public demo access and respects a private-access override. It mocks process execution and directory changes; no deployment or provider request is made. Run with the suite unittest command above.
