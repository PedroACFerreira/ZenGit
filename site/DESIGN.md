# ZenGit Showcase Design System

`site/index.html` is a standalone, zero-dependency, offline-ready single HTML document presenting `ZenGit` (`zgit`) as the sister tool to `ZenGrep` (`zrg`).

## Palette & Surface Rules

- **Default surface (`Paper Light`):** `#F5F4EE` page canvas, `#ECEAE1` card surface, `#FAF9F5` interactive control surface, `#D8D5CA` 1px structural rules, `#141615` primary ink, `#565E66` secondary ink.
- **Alternate surface (`Lab Dark` via 1-click header toggle):** `#111214` page canvas, `#171A1E` card surface, `#1D2127` control surface, `#282D34` 1px structural rules, `#E6EDF3` primary ink, `#9198A1` secondary ink.
- **Single functional accent:** `#1E6B24` (Forest Green on Paper Light) and `#B8F23A` (Signal Lime on Lab Dark), used strictly for matched commit nodes, `zgit` bars, and active state indicators. No blue/purple/cyan neon, no gradients, and no decorative blurs.

## Typography & Punctuation Hygiene

- **Display & UI copy:** `Adwaita Sans`, `Inter`, `system-ui`, `-apple-system`, `sans-serif` with tight display tracking (`-0.025em`) and `tabular-nums` on every metric.
- **Commands, OIDs, & 4-grams:** `JetBrains Mono`, `ui-monospace`, `SFMono-Regular`, `monospace`.
- **Punctuation gate:** Zero em-dashes, en-dashes, middle-dot chains, or decorative figure numbers.

## Interactive Demonstrations

1. **Hero Commit-History 4-Gram Bloom Visualizer:** Live interactive 128-cell commit matrix (`25,131` commits) that slices any typed or preset `-S` / `-G` query into 4-gram CNF clauses and highlights surviving candidate blocks vs pruned blocks.
2. **Measured Benchmark & RAM Switcher:** Switches across the `25,131`-commit scale repo, the real `ZenGrep` (`2,395`-commit) Rust repo, and multi-core `-p` patch rendering, paired with an explicit *"When `zgit` won't help"* engineering box.
3. **Headless Process & Singleflight Guard Explorer:** Interactive state diagram comparing direct `execvp` on writes and interactive TTYs, non-TTY orphan pipe reaping, and `ZGITFLT8` empty-tree diff storm coalescing.
