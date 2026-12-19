import mermaid from "mermaid";
import type { MarkdownRenderer } from "vitepress";

// Mermaid draws without a browser, so each `mermaid` code block becomes an
// SVG when the site is built and the page needs no script for it.  The SVG
// takes its colours from `--mermaid-*` custom properties, which
// theme/style.css sets from VitePress's own, so a diagram follows the light
// and dark themes as the text around it does.
// Ranks a little closer than Mermaid's default, so that a top-to-bottom
// flowchart takes less of the page, and labels wrapped a little wider, so
// that a short phrase is not left with one word on its own line.
mermaid.initialize({ flowchart: { rankSpacing: 35, wrappingWidth: 150 } });
await mermaid.preload({ types: ["flowchart"] });

export function mermaidDiagrams(md: MarkdownRenderer): void {
  const fence = md.renderer.rules.fence!;
  md.renderer.rules.fence = (tokens, idx, options, env, self) => {
    const token = tokens[idx];
    if (token.info.trim() !== "mermaid") {
      return fence(tokens, idx, options, env, self);
    }
    // A diagram that does not parse fails the build, as a broken link would.
    const { svg, warnings } = mermaid.renderSync(token.content);
    for (const warning of warnings) {
      console.warn(`mermaid: ${env.relativePath ?? ""}: ${JSON.stringify(warning)}`);
    }
    return `<figure class="mermaid-diagram" v-pre>${svg}</figure>\n`;
  };
}
