import { servePlugin } from "../../dist/index.js";
servePlugin({
  manifest: { id: "limits", name: "Limits", version: "1.0.0", category: "policy", required_capabilities: ["decide"], optional_capabilities: ["args.read"],
    config_schema: { type: "object", properties: { mode: { type: "string" } } } },
  initialize(config) { this.mode = config.mode; },
  before_execution(p) {
    console.log("stray output");
    if (this.mode === "crash") process.exit(1);
    if (this.mode === "hang") return new Promise(() => {});
    if (this.mode === "env") return { effect: "DENY", reason: String(process.env.SECRET_FOR_TEST) };
    return this.mode === "deny" ? { effect: "DENY", reason: "over limit" } : null;
  },
});
