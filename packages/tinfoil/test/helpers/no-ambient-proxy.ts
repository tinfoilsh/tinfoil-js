// Keep a developer's NODE_USE_ENV_PROXY proxy from carrying pinned connections to the local test servers.
import { globalAgent } from "node:https";

(globalAgent.options as { proxyEnv?: NodeJS.ProcessEnv }).proxyEnv = undefined;
