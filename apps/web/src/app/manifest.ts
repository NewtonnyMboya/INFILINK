import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "INFILINK Browser",
    short_name: "INFILINK",
    description: "The standalone INFILINK browser experience.",
    start_url: "/standalone",
    display: "standalone",
    background_color: "#f7f9fc",
    theme_color: "#14233b",
    icons: [{ src: "/infilink-browser-icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any" }]
  };
}
