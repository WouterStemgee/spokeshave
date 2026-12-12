---
name: explore-architecture
description: >
  Explores the structure of the repository with Spokeshave's dependency graph: the components,
  what depends on what, the dependencies across a file's or directory's boundary, cycles and rule
  violations, and the weakest directories. Read-only. Use for "how is this codebase organised",
  "what depends on this module", "what would this change affect", "where does this code belong".
---

# Explore architecture

Answer structural questions from the dependency graph, then confirm in the code. Never change
files. In Claude Code, hand the question to the `spokeshave:architecture-explorer` agent when it is
available; it follows these same steps in its own context.

Use the MCP tools when they are available (`architecture_get_internal`,
`architecture_get_external_deps`, `architecture_get_worst_dirs`, `architecture_get_findings`);
otherwise use the command line:

| Question | Command |
|---|---|
| What are the components and how do they depend on each other? | `spokeshave architecture internal [directory]` |
| What depends on this file or directory, or what does it use? | `spokeshave architecture deps <path> --direction incoming\|outgoing` |
| Where is the structure weakest? | `spokeshave architecture worst --count 10` |
| Which dependencies break a rule or form a cycle? | `spokeshave architecture findings [--path <path>]` |
| A picture of the components | `spokeshave architecture graph --level component --format dot` |

## Steps

1. Start from the top-level components, then narrow down to the directories the question is about.
2. For impact questions, list the incoming dependencies of what would change, with counts.
3. Read the files the graph points at before you explain how they work; cite paths and lines.
4. The graph leaves out references it cannot resolve to exactly one module. A missing dependency
   means "not measured", not "independent": mention it when the answer depends on it.

Report the answer first, then the evidence, in a few lines.
