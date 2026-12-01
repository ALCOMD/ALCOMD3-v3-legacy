import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { V4HandoffButton } from "@/components/V4HandoffButton";

const state = vi.hoisted(() => ({
	version: "3.5.0",
	check: vi.fn(),
	start: vi.fn(),
	success: vi.fn(),
	error: vi.fn(),
}));

vi.mock("@/lib/global-info", () => ({
	useGlobalInfo: () => ({
		version: state.version,
		checkForUpdates: false,
	}),
}));
vi.mock("@/lib/bindings", () => ({
	commands: {
		utilCheckV4Handoff: state.check,
		utilStartV4Handoff: state.start,
	},
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({}) }));
vi.mock("@/lib/i18n", () => ({ tc: (key: string) => key }));
vi.mock("@/lib/toast", () => ({
	toastSuccess: state.success,
	toastThrownError: state.error,
}));
vi.mock("@/components/ui/dialog", () => ({
	Dialog: ({ open, children }: { open: boolean; children: ReactNode }) =>
		open ? <div>{children}</div> : null,
	DialogContent: ({ children }: { children: ReactNode }) => (
		<div>{children}</div>
	),
	DialogTitle: ({ children }: { children: ReactNode }) => <h2>{children}</h2>,
	DialogDescription: ({ children }: { children: ReactNode }) => (
		<p>{children}</p>
	),
	DialogFooter: ({ children }: { children: ReactNode }) => (
		<div>{children}</div>
	),
}));

function button(text: string): HTMLButtonElement {
	const result = [...document.querySelectorAll("button")].find(
		(element) => element.textContent === text,
	);
	if (!result) throw new Error(`Missing button function () { [native code] }`);
	return result;
}

describe("explicit v4 handoff", () => {
	let root: Root;
	beforeEach(async () => {
		state.version = "3.5.0";
		state.check.mockResolvedValue({
			token: "verified",
			latest_version: "4.0.0",
		});
		state.start.mockResolvedValue(undefined);
		Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
		const host = document.createElement("div");
		document.body.append(host);
		root = createRoot(host);
		await act(async () => root.render(<V4HandoffButton />));
	});
	afterEach(async () => {
		await act(async () => root.unmount());
		Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: false });
	});

	it("requires explicit confirmation and defaults credentials to off even without self-updating", async () => {
		await act(async () => button("handoff:check").click());
		expect(state.start).not.toHaveBeenCalled();
		const checkbox = document.querySelector('[role="checkbox"]');
		expect(checkbox?.getAttribute("aria-checked")).toBe("false");
		await act(async () => button("handoff:confirm").click());
		expect(state.start).toHaveBeenCalledExactlyOnceWith(
			"verified",
			false,
			false,
		);
	});

	it("requires consent bound to the signed Discord package before starting", async () => {
		state.check.mockResolvedValue({
			token: "verified",
			latest_version: "4.0.0",
			discord_package_sha256: "signed-package",
			discord_consent_required: true,
		});
		await act(async () => button("handoff:check").click());
		expect(button("handoff:confirm").disabled).toBe(true);
		const choices =
			document.querySelectorAll<HTMLButtonElement>('[role="checkbox"]');
		await act(async () => choices[1]?.click());
		expect(button("handoff:confirm").disabled).toBe(false);
		await act(async () => button("handoff:confirm").click());
		expect(state.start).toHaveBeenCalledExactlyOnceWith(
			"verified",
			false,
			true,
		);
	});

	it("cancelled confirmation leaves the running version alone", async () => {
		await act(async () => button("handoff:check").click());
		await act(async () => button("handoff:cancel").click());
		expect(state.start).not.toHaveBeenCalled();
		expect(document.querySelector("h2")).toBeNull();
	});

	it("unavailable handoff does not start an upgrade", async () => {
		state.check.mockResolvedValue(null);
		await act(async () => button("handoff:check").click());
		expect(state.success).toHaveBeenCalledWith("handoff:no upgrade");
		expect(state.start).not.toHaveBeenCalled();
	});

	it("does not expose the action in a source version that cannot hand off", async () => {
		state.version = "3.4.0";
		await act(async () => root.render(<V4HandoffButton />));
		expect(document.querySelector("button")).toBeNull();
		expect(state.check).not.toHaveBeenCalled();
	});
});
