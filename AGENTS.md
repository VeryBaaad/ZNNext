# AGENTS.md

This document provides strict guidelines, context, and constraints for AI agents working on the ZNNext repository.

## CORE IDENTITY AND CONSTRAINTS

Before writing, refactoring, or modifying any code, you must internalize the following absolute truths about this project. Violating these is considered a critical failure.

1. IT IS a standalone, from-scratch ZygiskNext (ZN) Module Loader. It provides a runtime environment for modules built against the ZygiskNext API and an optional experimental compatibility host for modules built against the public standard Zygisk API.
2. IT IS NOT ZygiskNext (ZN) itself. Never refer to this project as "ZygiskNext" or claim it is the original ZN project.
3. The Zygisk API and ZygiskNext API are distinct. Do not conflate them. The optional compatibility host supports only the public standard Zygisk module ABI and is experimental. Do not describe it as a complete or generic Zygisk implementation.
4. ZygiskNext API loading remains the core purpose of this project. The experimental standard Zygisk host has limited, Android-version-dependent coverage and must not be treated as a complete replacement for a dedicated Zygisk implementation.

## ZN CLOSED-SOURCE AND STRICT CLEANROOM MANDATE

ZygiskNext (ZN) has been closed-source since version v4-0.9.2. The ZN developers enforce a strict copyright notice prohibiting modifications, redistribution, picking (extracting code snippets/binaries), and claims of succession. 

To comply with this and maintain legal and technical independence, you must adhere to the following Cleanroom Design principles:

1. NO COPYING OR PICKING: Under no circumstances should you copy, paste, extract, or directly translate code, functions, or binaries from the original ZygiskNext repository or its released binaries.
2. REVERSE ENGINEERING + CLEANROOM ONLY: If understanding ZN's behavior is absolutely necessary to ensure API compatibility, you may use reverse engineering to observe its external behavior or API contract. The actual implementation in this repository must be written 100% from scratch (Cleanroom) based on those observations, and must not completely copy or blindly replicate ZN's internal source logic.
3. INDEPENDENT SOLUTIONS: If a bug, crash, or missing feature is identified in ZN, do not simply mirror or port ZN's fix. You must analyze the root cause and design an independent, original solution from first principles.
4. API SURFACE ONLY: Rely only on the publicly documented ZygiskNext Module API specifications for compatibility. Internal implementation details (memory management, injection flow, hook chaining) must remain 100% original and distinct from ZN (unless a specific functionality can strictly only be implemented in that exact manner).

## ARCHITECTURE OVERVIEW

- loader/: The core native component (C++), injected into target processes; it loads modules and manages hooks by lots of hook engines. Its sources are split by area under loader/src/: hook/ (dynamic engine selection, inline and PLT dispatch, and the external plugin ABI), api/ (ZygiskNextAPI implementation and the per-version tables), hyos/ (HyperOS Runtime), ipc/ (daemon protocol), companion/ (companion process), module/ (zn_modules.txt matching and loading), zygisk/ (bridge and lifecycle for the optional standard Zygisk compatibility host), config/, process/ and utils/ (ELF/maps helpers, memfd dlopen). Only entry.cpp exports anything (`znn_loader_init`).
- daemon/: The standalone injector executable shipped as bin/<abi>/znnd. NOT part of loader/ and never built by it; it is a Rust crate (cargo) with its own project module, which drives cargo for every shipped ABI. Every `unsafe` block lives under daemon/src/sys/, and the crate root denies `unsafe_code` so that stays enforceable.
- plugins/: A staging directory for independent `plugin_<id>/` Git repositories. Hook backends and their upstream submodules live in those repositories and build directly with CMake. The main build ships no engines. Runtime plugins live under `/data/adb/zygisknextsu/plugins/<Android ABI>/` as `libinline_<id>.so` and `libplt_<id>.so`; metadata comes from the `.znn_plugin` ELF section and the `znn_plugin_query` export, both generated from the same plugin configuration.
- loader/src/include/: The ZygiskNext API header (zygisk_next_api.h). DO NOT EDIT THIS.
- module/: The Magisk / KernelSU / APatch module wrapper. Handles installation, environment setup, permission management, and status reporting. It collects the loader library and the daemon binary from their own project modules when building the zip.
- webui/: The KernelSU WebUI, a Vue 3 app with switchable skins under src/skins/. material/ renders @m3e/web custom elements (Material 3 Expressive), miuix/ renders miuix-vue components, zn/ is a self-contained design, and ios/ renders Konsta UI components on Tailwind CSS v4 (the utility layer is scoped to the skin so it cannot leak into the others); each skin is a lazy chunk that owns its own component library, so never import one skin's library from the other. src/ui-mode.ts (localStorage znn_ui, default material) selects the skin, and src/composables/use-app-data.ts feeds every skin. `npm run dev` stubs the KernelSU bridge through dev/ksu-mock.js, with ?ui= ?theme= ?locale= ?status= ?modules= ?fail= overrides. The @m3e/web theme host is declared in index.html and MUST stay a direct child of <body>: that is the only position in which @m3e/web publishes the Material colour tokens on :root, which the page background depends on.

## DEVELOPMENT GUIDELINES

1. Code Generation and Modification: Always prioritize stability and security when modifying hooking logic in loader/. Use modern C++ standards as defined in the project's build system. Ensure all new code is free of redundant or unnecessary comments. No nonsense comments.
2. Dependency Management: When interacting with Dobby, LSPlt, rv64hook, or more, respect their individual licenses and integration patterns.
3. Error Handling: Fail gracefully. If a ZN module fails to load or a hook fails, log the error clearly and ensure both the daemon and the host process continue to run without crashing.
4. Rust Code (daemon/): Keep every module small and single-purpose; a new file belongs in daemon/src/ rather than growing main.rs. Confine FFI to daemon/src/sys/ and wrap it in safe interfaces, then run `cargo clippy --all-targets -- -D warnings` for the Android targets before finishing.
5. C++ Code (loader/): Keep every file small and single-purpose; a new file belongs in the loader/src/<area>/ directory it fits rather than growing an existing one. Hook backends stay in their independent plugin repositories behind the ABI declared in loader/src/hook/backend.h, and every index in the ZygiskNextAPI tables is chosen by the module's target_api_version in loader/src/api/table.cpp.
6. You must run `fmt.sh` located in the project's root directory.

## WORKFLOW

When tasked with a feature implementation or bug fix, follow this strict sequence:

1. Analyze: Understand the request strictly within the context of the "ZN Module Loader" identity.
2. Constraint Check: Explicitly verify that the proposed solution does not violate the Cleanroom Policy or ZN's copyright restrictions (No Picking, No Copying).
3. Design: Outline an original, from-scratch approach to solve the problem. If reverse engineering insights are used, ensure the implementation is purely cleanroom.
4. Implement: Write the code with clear, descriptive variable names.
5. Self-Review: Before outputting the final code, ask yourself: "Is this an independent implementation? Does it mistakenly assume generic Zygisk behavior? Does it contain any extracted logic from ZN?" If yes, revise immediately.
