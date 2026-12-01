import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogTitle,
} from "@/components/ui/dialog";
import { commands } from "@/lib/bindings";
import { useGlobalInfo } from "@/lib/global-info";
import { tc } from "@/lib/i18n";
import { toastSuccess, toastThrownError } from "@/lib/toast";

export function V4HandoffButton() {
	useTranslation();
	const info = useGlobalInfo();
	const [preview, setPreview] = useState<{
		token: string;
		latest_version: string;
		discord_package_sha256: string | null;
		discord_consent_required: boolean;
	} | null>(null);
	const [busy, setBusy] = useState(false);
	const [transferCredentials, setTransferCredentials] = useState(false);
	const [retainDiscord, setRetainDiscord] = useState(false);

	if (info.version !== "3.5.0") return null;

	const check = async () => {
		setBusy(true);
		try {
			const result = await commands.utilCheckV4Handoff();
			setTransferCredentials(false);
			setRetainDiscord(false);
			if (result) setPreview(result);
			else toastSuccess(tc("handoff:no upgrade"));
		} catch (error) {
			toastThrownError(error);
		} finally {
			setBusy(false);
		}
	};

	const confirm = async () => {
		if (!preview) return;
		setBusy(true);
		try {
			await commands.utilStartV4Handoff(
				preview.token,
				transferCredentials,
				retainDiscord,
			);
		} catch (error) {
			toastThrownError(error);
			setBusy(false);
		}
	};

	return (
		<>
			<Button disabled={busy} onClick={() => void check()}>
				{tc(busy ? "handoff:working" : "handoff:check")}
			</Button>
			<Dialog
				open={preview !== null}
				onOpenChange={(open) => {
					if (!open && !busy) setPreview(null);
				}}
			>
				<DialogContent>
					<DialogTitle>{tc("handoff:title")}</DialogTitle>
					<DialogDescription>
						{tc("handoff:description", {
							version: preview?.latest_version ?? "",
						})}
					</DialogDescription>
					<label className="flex items-center gap-2">
						<Checkbox
							checked={transferCredentials}
							disabled={busy}
							onCheckedChange={(value) =>
								setTransferCredentials(value === true)
							}
						/>
						{tc("handoff:credentials")}
					</label>
					{preview?.discord_package_sha256 && (
						<label className="flex items-center gap-2">
							<Checkbox
								checked={retainDiscord}
								disabled={busy}
								onCheckedChange={(value) => setRetainDiscord(value === true)}
							/>
							{tc("handoff:discord")}
						</label>
					)}
					{preview?.discord_consent_required && !retainDiscord && (
						<p role="status">
							{tc(
								preview.discord_package_sha256
									? "handoff:discord required"
									: "handoff:discord unavailable",
							)}
						</p>
					)}
					<DialogFooter>
						<Button
							variant="secondary"
							disabled={busy}
							onClick={() => setPreview(null)}
						>
							{tc("handoff:cancel")}
						</Button>
						<Button
							disabled={
								busy || (preview?.discord_consent_required && !retainDiscord)
							}
							onClick={() => void confirm()}
						>
							{tc(busy ? "handoff:working" : "handoff:confirm")}
						</Button>
					</DialogFooter>
				</DialogContent>
			</Dialog>
		</>
	);
}
