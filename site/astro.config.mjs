import { defineConfig } from "astro/config";
import sitemap from "@astrojs/sitemap";

export default defineConfig({
  site: "https://bedstone.dev",
  trailingSlash: "always",
  output: "static",
  compressHTML: false,
  build: {
    format: "directory",
  },
  integrations: [sitemap()],
  vite: {
    build: {
      assetsInlineLimit: 0,
    },
  },
});
