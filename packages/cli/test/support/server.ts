import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { TestHost } from "./host.js";

export interface ServedRequest {
  readonly method: string;
  readonly url: URL;
  readonly authorization: string | undefined;
}
type Reply = { readonly status: number; readonly body: unknown } | "hang up" | undefined;

/**
 * Serves one repository of a test host on a real socket, behind a gateway: `prefix` stands for the base
 * path of the repository, and the gateway keeps the query parameters that belong to it.
 */
export class Gateway {
  readonly requests: ServedRequest[] = [];
  respond: ((request: IncomingMessage) => Reply) | undefined;
  private constructor(
    private readonly server: Server,
    readonly origin: string,
  ) {}

  static async start(host: TestHost, prefix: string | RegExp, ownParameters: readonly string[] = []): Promise<Gateway> {
    const server = createServer((request, response) => {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => {
        const url = new URL(request.url!, "http://127.0.0.1");
        gateway.requests.push({ method: request.method!, url, authorization: request.headers.authorization });
        const custom = gateway.respond?.(request);
        if (custom === "hang up") return void request.socket.destroy();
        if (custom) {
          response.writeHead(custom.status, { "content-type": "application/json" });
          return void response.end(JSON.stringify(custom.body));
        }
        const inner = new URL(host.url() + url.pathname.replace(prefix, "") + url.search);
        for (const name of ownParameters) inner.searchParams.delete(name);
        const headers = new Headers(request.headers.authorization ? { authorization: request.headers.authorization } : {});
        const body = request.method === "GET" ? {} : { body: Buffer.concat(chunks) };
        void host.handle(new Request(inner, { method: request.method!, headers, ...body })).then(async (answer) => {
          response.writeHead(answer.status, { "content-type": answer.headers.get("content-type") ?? "application/json" });
          response.end(Buffer.from(await answer.arrayBuffer()));
        });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const gateway: Gateway = new Gateway(server, `http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    return gateway;
  }

  async stop(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise((resolve) => this.server.close(resolve));
  }
}
