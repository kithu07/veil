// The smallest useful agent: one tool, both modules.
import { Governance } from "@governance-os/core";

const agent = {
  name: "report-writer",
  tools: { readFile: async ({ path }) => "Sales in Pune grew by 12% in 2025." },
  async run({ input }) { return this.tools.readFile({ path: "sales.txt" }); },
};

const governance = new Governance({ modules: ["consent", "proof"], mode: "local" });
const governed = governance.protect(agent, { permissions: { readFile: "allow" } });

const result = await governed.run({ input: "Prepare my report" });

console.log(result.output);
console.log(result.evidence.map((e) => e.source_id));
console.log(result.receipt.claims[0].status);
console.log(result.auditId);
await governance.close();
