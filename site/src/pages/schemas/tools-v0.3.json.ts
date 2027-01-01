import type { APIRoute } from "astro";
import catalog from "../../../../packages/core/tools.json?raw";

/** Publishes the catalog of @bedstone/core byte for byte, at the address its `$id` names. */
export const GET: APIRoute = () =>
  new Response(catalog, { headers: { "Content-Type": "application/json; charset=utf-8" } });
