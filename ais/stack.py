"""Starts the five services as real HTTP servers on 127.0.0.1."""
import socket
import threading
import time

import uvicorn

from . import agents, auth_server, policy, saas_api


class Stack:
    def __init__(self, vulnerable: bool, base_port: int | None = None):
        # Bind every socket first, so each service knows the others' addresses.
        self._sockets = []
        for offset in range(5):
            sock = socket.socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", base_port + offset if base_port else 0))
            self._sockets.append(sock)
        urls = [f"http://127.0.0.1:{s.getsockname()[1]}" for s in self._sockets]
        self.as_url, planner_url, tool_url, saas_url, self.crm_url = urls
        self.planner_url = f"{planner_url}/invoke"

        self.auth = auth_server.AuthServer(self.as_url)
        token_url, jwks_url = f"{self.as_url}/token", f"{self.as_url}/jwks"
        hops = [
            (policy.PLANNER, planner_url, policy.TOOL_AGENT, f"{tool_url}/invoke"),
            (policy.TOOL_AGENT, tool_url, policy.SAAS_AGENT, f"{saas_url}/invoke"),
            (policy.SAAS_AGENT, saas_url, policy.CRM_API, f"{self.crm_url}/accounts/read"),
        ]
        self.agents = {}
        for name, url, next_audience, next_url in hops:
            agent = agents.Agent(name, f"{url}/invoke", token_url, jwks_url, next_audience,
                                 next_url, vulnerable, first_hop=name == policy.PLANNER)
            self.agents[name] = agent
            self.auth.agents[name] = agent.key
        self.crm = saas_api.CrmApi(self.crm_url, jwks_url, vulnerable)

        apps = [auth_server.build_app(self.auth),
                *(agents.build_app(a) for a in self.agents.values()),
                saas_api.build_app(self.crm)]
        self._servers = [uvicorn.Server(uvicorn.Config(app, log_level="error")) for app in apps]

    def __enter__(self):
        self._threads = [threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
                         for server, sock in zip(self._servers, self._sockets)]
        for thread in self._threads:
            thread.start()
        deadline = time.time() + 15
        while not all(server.started for server in self._servers):
            if time.time() > deadline:
                raise RuntimeError("services did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *_):
        for server in self._servers:
            server.should_exit = True
        for thread in self._threads:
            thread.join(timeout=5)
