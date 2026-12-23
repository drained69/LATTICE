#!/usr/bin/env node
/**
 * lattice: post-quantum security for Stellar smart accounts.
 *
 * Installed as both `lattice` and `stellar-lattice`, so with the binary on
 * PATH it also works as a Stellar CLI plugin: `stellar lattice scan C...`.
 */
import { Command, Option } from "commander";
import { accountCommands } from "./cli/commands/account.js";
import { demoCommand } from "./cli/commands/demo.js";
import { recoveryCommands } from "./cli/commands/recovery.js";
import { scanCommand } from "./cli/commands/scan.js";
import { setupCommands } from "./cli/commands/setup.js";

const program = new Command();
program
  .name("lattice")
  .description("Post-quantum (ML-DSA) security for Stellar smart accounts")
  .version("0.1.0")
  .addOption(new Option("-n, --network <name>", "testnet, mainnet or local").default(process.env.LATTICE_NETWORK ?? "testnet"));

setupCommands(program);
accountCommands(program);
recoveryCommands(program);
scanCommand(program);
demoCommand(program);

program.parseAsync(process.argv);
