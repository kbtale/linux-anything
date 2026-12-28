(() => {
  const INSTALL_COMMANDS = {
    npm: "npm install -g linux-anything",
    binstall: "cargo binstall linux-anything",
    cargo: "cargo install --locked linux-anything"
  };

  const stdio = args => JSON.stringify({ mcpServers: { "linux-anything": { command: "linux-anything", args } } }, null, 2);
  const AGENTS = {
    antigravity: {
      globalMcp: "~/.gemini/config/plugins/linux-anything/mcp_config.json",
      projectMcp: ".agents/plugins/linux-anything/mcp_config.json",
      globalSkill: "~/.gemini/config/plugins/linux-anything/skills/linux-anything/SKILL.md",
      projectSkill: ".agents/plugins/linux-anything/skills/linux-anything/SKILL.md",
      snippet: stdio
    },
    claude: {
      globalMcp: "~/.claude.json",
      projectMcp: ".mcp.json",
      globalSkill: "~/.claude/skills/linux-anything/SKILL.md",
      projectSkill: ".claude/skills/linux-anything/SKILL.md",
      snippet: (args) => JSON.stringify({ mcpServers: { "linux-anything": { type: "stdio", command: "linux-anything", args } } }, null, 2)
    },
    t3code: {
      globalMcp: "~/.t3/userdata/settings.json",
      projectMcp: ".t3/settings.json",
      globalSkill: "~/.t3/skills/linux-anything/SKILL.md",
      projectSkill: ".agents/skills/linux-anything/SKILL.md",
      snippet: stdio
    },
    cursor: {
      globalMcp: "~/.cursor/mcp.json",
      projectMcp: ".cursor/mcp.json",
      globalSkill: "~/.cursor/skills/linux-anything/SKILL.md",
      projectSkill: ".cursor/skills/linux-anything/SKILL.md",
      snippet: stdio
    },
    vscode: {
      globalMcp: "Code/User/mcp.json",
      projectMcp: ".vscode/mcp.json",
      globalSkill: "~/.copilot/skills/linux-anything/SKILL.md",
      projectSkill: ".github/skills/linux-anything/SKILL.md",
      snippet: (args) => JSON.stringify({ servers: { "linux-anything": { type: "stdio", command: "linux-anything", args } } }, null, 2)
    },
    zed: {
      globalMcp: "zed/settings.json",
      projectMcp: ".zed/settings.json",
      globalSkill: "~/.agents/skills/linux-anything/SKILL.md",
      projectSkill: ".agents/skills/linux-anything/SKILL.md",
      snippet: (args) => JSON.stringify({ context_servers: { "linux-anything": { command: "linux-anything", args } } }, null, 2)
    },
    windsurf: {
      globalMcp: "~/.codeium/windsurf/mcp_config.json",
      projectMcp: ".windsurf/mcp_config.json",
      globalSkill: "~/.codeium/windsurf/skills/linux-anything/SKILL.md",
      projectSkill: ".windsurf/skills/linux-anything/SKILL.md",
      snippet: stdio
    },
    codex: {
      globalMcp: "~/.codex/config.toml",
      projectMcp: ".codex/config.toml",
      globalSkill: "~/.codex/skills/linux-anything/SKILL.md",
      projectSkill: ".agents/skills/linux-anything/SKILL.md",
      snippet: (args) => `[mcp_servers.linux-anything]\ncommand = "linux-anything"\nargs = ${JSON.stringify(args)}`
    },
    cline: {
      globalMcp: "~/.cline/data/settings/cline_mcp_settings.json",
      projectMcp: ".cline/mcp.json",
      globalSkill: "~/.cline/skills/linux-anything/SKILL.md",
      projectSkill: ".cline/skills/linux-anything/SKILL.md",
      snippet: (args) => JSON.stringify({ mcpServers: { "linux-anything": { command: "linux-anything", args, disabled: false } } }, null, 2)
    },
    roo: {
      globalMcp: "Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json",
      projectMcp: ".roo/mcp.json",
      globalSkill: "~/.roo/skills/linux-anything/SKILL.md",
      projectSkill: ".roo/skills/linux-anything/SKILL.md",
      snippet: (args) => JSON.stringify({ mcpServers: { "linux-anything": { command: "linux-anything", args, disabled: false } } }, null, 2)
    },
    kiro: {
      globalMcp: "~/.kiro/settings/mcp.json",
      projectMcp: ".kiro/settings/mcp.json",
      globalSkill: "~/.kiro/skills/linux-anything/SKILL.md",
      projectSkill: ".kiro/skills/linux-anything/SKILL.md",
      snippet: stdio
    },
    "gemini-cli": {
      globalMcp: "~/.gemini/settings.json",
      projectMcp: ".gemini/settings.json",
      globalSkill: "~/.gemini/skills/linux-anything/SKILL.md",
      projectSkill: ".gemini/skills/linux-anything/SKILL.md",
      snippet: stdio
    },
    opencode: {
      globalMcp: "~/.config/opencode/opencode.json",
      projectMcp: "opencode.json",
      globalSkill: "~/.config/opencode/skills/linux-anything/SKILL.md",
      projectSkill: ".opencode/skills/linux-anything/SKILL.md",
      snippet: (args) => JSON.stringify({ mcp: { "linux-anything": { type: "local", command: ["linux-anything", ...args], enabled: true } } }, null, 2)
    }
  };

  const OBSERVERS = {
    Process: "Compare exit codes and the exact bytes written to standard output and error.",
    Filesystem: "Check which files changed, their contents and the case of each path.",
    Preferences: "Compare Windows Registry or macOS settings with the values saved on Linux.",
    Services: "Test how a service handles requests, timeouts, disconnects and restarts.",
    Desktop: "Interact with native controls and compare the resulting screenshots.",
    Audio: "Check recorded audio levels, sample rates and frame counts.",
    Video: "Decode video with FFmpeg and compare frames within the limits you set.",
    Graphics: "Compare rendered pixels, computed values and text drawn with different fonts.",
    Multimedia: "Compare audio effects, speech output and camera frames.",
    Enterprise: "Test authentication, proxies, local communication and recovery after suspend.",
    Hardware: "Check what happens when virtual devices disconnect or deny a request."
  };

  const $ = selector => document.querySelector(selector);
  const guide = $(".guide");
  const sections = [...document.querySelectorAll(guide ? ".guide section" : "main > section")];
  const menu = $("#menu");
  const navigation = guide ? $(".contents") : $("#navigation");
  const close = () => menu.setAttribute("aria-expanded", "false");

  menu.onclick = () => menu.setAttribute("aria-expanded", menu.getAttribute("aria-expanded") !== "true");
  document.addEventListener("click", event => {
    if (!menu.contains(event.target)) close();
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
      close();
      menu.focus();
    }
  });
  document.addEventListener("focusin", event => {
    const element = event.target;
    if (!element.closest("header")) close();
    if (!element.matches(":focus-visible") || element.closest("header")) return;
    const rect = element.getBoundingClientRect();
    if (rect.top < $("header").offsetHeight + 6 || rect.bottom > innerHeight - 6) {
      element.scrollIntoView({ block: "center", behavior: "instant" });
    }
  });

  const updateNavigation = () => {
    const atEnd = scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
    const current = guide && atEnd ? sections.at(-1) : sections.findLast(section => section.getBoundingClientRect().top <= innerHeight * .45);
    const active = current ?? (guide ? sections[0] : null);
    for (const link of navigation.querySelectorAll("a")) {
      if (link.hash === "#" + active?.id) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  };
  const sizes = new ResizeObserver(entries => {
    for (const { target } of entries) {
      if (target.matches(".art")) target.parentElement.style.setProperty("--art-height", target.offsetHeight + "px");
      else target.style.setProperty("--height", target.offsetHeight + "px");
    }
    updateNavigation();
  });
  document.querySelectorAll(".sheet, .art").forEach(sheet => sizes.observe(sheet));
  window.addEventListener("scroll", updateNavigation, { passive: true });
  updateNavigation();

  let timer;
  const notice = $("#notice");
  async function copy(value) {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      const active = document.activeElement;
      const field = document.createElement("textarea");
      field.style.cssText = "position:fixed;inset:0;opacity:0";
      field.value = value;
      document.body.append(field);
      try {
        field.select();
        return document.execCommand("copy");
      } catch {
        return false;
      } finally {
        field.remove();
        active.focus({ preventScroll: true });
      }
    }
    return true;
  }

  function bindCopy(button, text) {
    const icon = button.querySelector("use");
    button.onclick = async () => {
      const success = await copy(text());
      clearTimeout(timer);
      notice.textContent = success ? "Copied" : "Select and copy manually";
      if (success) icon.setAttribute("href", "#check");
      timer = setTimeout(() => notice.textContent = "", 1600);
      setTimeout(() => icon.setAttribute("href", "#copy"), 1600);
    };
  }

  function addCopy(pre) {
    const button = document.createElement("button");
    button.setAttribute("aria-label", "Copy command");
    button.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#copy"/></svg>';
    bindCopy(button, () => pre.querySelector("code").textContent);
    pre.append(button);
  }
  document.querySelectorAll("pre").forEach(addCopy);

  if (guide) return;

  bindCopy($("#copy-both"), () => $("#install-command").textContent + "\n" + $("#setup-command").textContent);
  bindCopy($("#copy-prompt"), () => "What stands between this app and Linux? Use linux-anything to assess the current project. Show me the Windows dependencies with file locations, suggest native Linux equivalents, and propose a scenario to record on Windows and replay on Linux. Start with a read-only assessment and wait for my approval before changing files.");

  const installers = document.querySelectorAll("[data-install]");
  for (const button of installers) {
    button.onclick = () => {
      installers.forEach(item => item.setAttribute("aria-pressed", item === button));
      $("#install-command").textContent = INSTALL_COMMANDS[button.dataset.install];
    };
  }

  function renderSetup() {
    const id = $("#agent").value;
    const client = AGENTS[id];
    const project = $("#project").checked;
    const execute = $("#execute").checked;
    const command = "linux-anything setup" + (client ? " --client " + id : "");
    $("#setup-command").textContent = command + (project ? " --project" : "") + (execute ? " --allow-execution" : "");
    const preview = $("#preview");
    preview.replaceChildren();
    if (!client) return;
    const args = ["mcp"];
    if (execute) args.push("--allow-execution");
    if (project) args.push("--workspace-root", ".");
    const paths = document.createElement("p");
    const skill = document.createElement("p");
    paths.textContent = "MCP · " + (project ? client.projectMcp : client.globalMcp);
    skill.textContent = "Skill · " + (project ? client.projectSkill : client.globalSkill);
    const pre = document.createElement("pre");
    const code = document.createElement("code");
    code.textContent = client.snippet(args);
    pre.append(code);
    addCopy(pre);
    preview.append(paths, skill, pre);
  }
  $(".commands").addEventListener("change", renderSetup);
  renderSetup();

  const observer = $("#observer");
  for (const name of Object.keys(OBSERVERS)) observer.add(new Option(name, name));
  observer.onchange = () => $("#observation").textContent = OBSERVERS[observer.value];
  observer.onchange();
})();
