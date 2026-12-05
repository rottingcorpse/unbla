#!/usr/bin/env node
/** unbla MCP server entry point — stdio JSON-RPC (see src/mcp.js). */
import { startMcpServer } from "../src/mcp.js";

startMcpServer().then(() => process.exit(0));