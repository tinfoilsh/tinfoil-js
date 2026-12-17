/** A local HTTP CONNECT proxy for tests, recording the `host:port` of each tunnel it opens. */
import { createServer } from "node:http";
import { connect, type AddressInfo, type Socket } from "node:net";

export interface ConnectProxy {
  /** `http://127.0.0.1:<port>` */
  readonly url: string;
  readonly tunnels: string[];
  close(): Promise<void>;
}

export async function startConnectProxy(): Promise<ConnectProxy> {
  const tunnels: string[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((_req, res) => res.writeHead(405).end());
  server.on("connect", (req, client: Socket, head: Buffer) => {
    tunnels.push(req.url ?? "");
    sockets.add(client);
    client.once("close", () => sockets.delete(client));
    const [host, port] = (req.url ?? "").split(":");
    const upstream = connect(Number(port), host === "localhost" ? "127.0.0.1" : host, () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      upstream.write(head);
      upstream.pipe(client);
      client.pipe(upstream);
    });
    // Either side closing, by error or by close(), ends the other.
    upstream.on("error", () => {}).once("close", () => client.destroy());
    client.on("error", () => {}).once("close", () => upstream.destroy());
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    tunnels,
    async close() {
      // A tunnel's socket has left the server's own tracking, so it is ended here.
      for (const socket of sockets) socket.destroy();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/** Runs `body` with the proxy settings Node sets on its global agent from NODE_USE_ENV_PROXY replaced by `env`. */
export async function withProxyEnv(env: NodeJS.ProcessEnv | undefined, body: () => Promise<void>): Promise<void> {
  const { globalAgent } = await import("node:https");
  const options = globalAgent.options as { proxyEnv?: NodeJS.ProcessEnv };
  const saved = options.proxyEnv;
  options.proxyEnv = env;
  try {
    await body();
  } finally {
    options.proxyEnv = saved;
  }
}
