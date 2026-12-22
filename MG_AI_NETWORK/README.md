# MG AI Network — v0.1 foundation

MG AI Network is a new, separate project direction for independent on-device AI agents that can later cooperate directly over local networks.

## Important separation

- The existing MG-CHAIN blockchain implementation remains preserved in its archive branches and history.
- This directory is an initial AI-network foundation; it does not replace or delete MG-CHAIN.
- No central server is required by the intended architecture.
- Each phone must be able to operate independently while disconnected.

## v0.1 scope

This first foundation provides:
- an independent node object;
- bounded SQLite conversation/event memory;
- an explicit local-model adapter interface;
- offline operation when no peer connection exists.

It does **not** yet include a bundled language model, LAN peer discovery, phone-to-phone transport, federated learning, or automatic execution of commands. Those require separate implementations and security tests.

## Architecture roadmap

1. **Local node:** on-device model runtime, local memory, permissions and resource limits.
2. **Local peer transport:** authenticated direct connections over the same Wi-Fi/hotspot, with no relay server.
3. **Cooperation protocol:** exchange explicitly selected requests/results; peers remain independent.
4. **Collaborative learning:** optional privacy-preserving model updates, only after evaluation and consent.
5. **Android packaging:** Termux prototype first, then a dedicated Android application.

## Model adapter

The node accepts a callable with this shape:

`adapter(prompt: str) -> str`

A real local model runtime must be connected by the application. The foundation intentionally does not pretend that a model is bundled or that rule-based code is an AI model.

## Safety and privacy defaults

- No remote shell or arbitrary command execution.
- No sharing local memory automatically.
- No public listener in this version.
- No central coordinator.
- Network peers and model updates must be authenticated and bounded before enabling cooperation.

## Current status

Foundation only. The phone-to-phone network and actual on-device model integration are future milestones, not completed features.
