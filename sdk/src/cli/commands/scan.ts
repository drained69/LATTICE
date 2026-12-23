/** `scan`: the Quantum Readiness Scanner. */
import type { Command } from "commander";
import { loadDeployments } from "../../node.js";
import { Scanner } from "../../scan.js";
import { client } from "../context.js";
import { printReport, run } from "../output.js";

export function scanCommand(program: Command): void {
  program
    .command("scan")
    .description("Quantum readiness scan of any Stellar account or contract")
    .argument("<address>", "G… account or C… contract")
    .option("--json", "print JSON")
    .action((address, o) =>
      run(async () => {
        const cl = client(program);
        const report = await new Scanner(cl, loadDeployments(cl.net.name)).scan(address);
        if (o.json) console.log(JSON.stringify(report, null, 2));
        else printReport(report);
      }),
    );
}
