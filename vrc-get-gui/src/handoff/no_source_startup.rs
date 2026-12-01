//! A native choice before any v3 account data is created or opened.
use anyhow::{Context, Result};
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

struct Messages {
    prompt: &'static str,
    confirm: &'static str,
    continue_v3: &'static str,
    failure: &'static str,
}

fn messages(locale: &str) -> Messages {
    let locale = locale.to_ascii_lowercase().replace('_', "-");
    let (prompt, confirm, continue_v3, failure) = if locale.starts_with("zh-tw")
        || locale.starts_with("zh-hk")
        || locale.starts_with("zh-hant")
    {
        (
            "共用升級正在等待此帳號確認。目前的資料位置沒有 ALCOMD3 資料。確認此帳號沒有需要移轉的資料後，將驗證 ALCOMD；所有必要帳號完成後，才會清理共用的舊程式。您也可以繼續使用 ALCOMD3。",
            "確認沒有需移轉的資料",
            "繼續使用 ALCOMD3",
            "帳號確認未能完成。現有資料已保留。請重新啟動以重試，或在下次啟動時選擇繼續使用 ALCOMD3。",
        )
    } else if locale.starts_with("zh") {
        (
            "共享升级正在等待此账号确认。当前资料位置没有 ALCOMD3 资料。确认此账号没有需要迁移的资料后，将验证 ALCOMD；所有必要账号完成后，才会清理共享的旧程序。你也可以继续使用 ALCOMD3。",
            "确认没有需迁移的资料",
            "继续使用 ALCOMD3",
            "账号确认未能完成。现有资料已保留。请重新启动以重试，或在下次启动时选择继续使用 ALCOMD3。",
        )
    } else if locale.starts_with("ja") {
        (
            "共有アップグレードはこのアカウントの確認を待っています。現在のデータ保存先に ALCOMD3 のデータはありません。移行するデータがないことを確認すると ALCOMD を検証し、必要な全アカウントの完了後に共有の旧アプリを削除します。ALCOMD3 を使い続けることもできます。",
            "移行するデータがないことを確認",
            "ALCOMD3 を使い続ける",
            "アカウントの確認を完了できませんでした。既存のデータは保持されています。再起動して再試行するか、次回起動時に ALCOMD3 の利用を続けてください。",
        )
    } else if locale.starts_with("ko") {
        (
            "공유 업그레이드가 이 계정의 확인을 기다리고 있습니다. 현재 데이터 위치에는 ALCOMD3 데이터가 없습니다. 이전할 데이터가 없다고 확인하면 ALCOMD를 검증하고, 필요한 모든 계정이 완료된 후 공유된 이전 프로그램을 정리합니다. ALCOMD3를 계속 사용할 수도 있습니다.",
            "이전할 데이터가 없음을 확인",
            "ALCOMD3 계속 사용",
            "계정 확인을 완료하지 못했습니다. 기존 데이터는 보존되었습니다. 다시 시작해 재시도하거나, 다음 시작 시 ALCOMD3 계속 사용을 선택하세요.",
        )
    } else if locale.starts_with("de") {
        (
            "Das gemeinsame Upgrade wartet auf die Bestätigung dieses Kontos. Am aktuellen Datenpfad wurden keine ALCOMD3-Daten gefunden. Bestätigen Sie, dass nichts zu übertragen ist, um ALCOMD zu prüfen. Die gemeinsame alte Anwendung wird erst entfernt, wenn alle erforderlichen Konten fertig sind. Sie können ALCOMD3 auch weiterverwenden.",
            "Keine Daten zum Übertragen bestätigen",
            "ALCOMD3 weiterverwenden",
            "Die Kontobestätigung konnte nicht abgeschlossen werden. Vorhandene Daten wurden erhalten. Starten Sie die Anwendung für einen neuen Versuch neu oder verwenden Sie beim nächsten Start ALCOMD3 weiter.",
        )
    } else if locale.starts_with("fr") {
        (
            "La mise à niveau partagée attend la confirmation de ce compte. Aucune donnée ALCOMD3 n’a été trouvée à l’emplacement actuel. Confirmez qu’il n’y a rien à transférer pour vérifier ALCOMD. L’ancienne application partagée sera supprimée une fois tous les comptes requis terminés. Vous pouvez aussi continuer à utiliser ALCOMD3.",
            "Confirmer l’absence de données à transférer",
            "Continuer avec ALCOMD3",
            "La confirmation du compte n’a pas pu aboutir. Les données existantes sont conservées. Redémarrez pour réessayer ou choisissez de continuer avec ALCOMD3 au prochain démarrage.",
        )
    } else {
        (
            "The shared upgrade is waiting for this account. No ALCOMD3 data was found at its current data location. Confirm that there is nothing to migrate to verify ALCOMD. The shared old application is retired only after all required accounts finish. You can also continue using ALCOMD3.",
            "Confirm no data to migrate",
            "Continue using ALCOMD3",
            "The account confirmation could not finish. Existing data has been preserved. Restart to retry, or choose to continue using ALCOMD3 on the next start.",
        )
    };
    Messages {
        prompt,
        confirm,
        continue_v3,
        failure,
    }
}

fn current_messages() -> Messages {
    messages(&sys_locale::get_locale().unwrap_or_default())
}

pub(crate) async fn confirm_no_source_before_startup(app: &AppHandle) -> Result<bool> {
    let Ok((installed_gui, scope, _)) = crate::updater::handoff_installation(&app.env()) else {
        return Ok(false);
    };
    // This API derives the current account's actual KnownFolder/XDG location.
    // A pending machine ledger and strict source absence are both required.
    let candidate = alcomd3_handoff::pending_no_source(&installed_gui, scope)?;
    let Some(candidate) = candidate else {
        return Ok(false);
    };
    if !candidate.requires_resume() {
        let text = current_messages();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        app.dialog()
            .message(text.prompt)
            .title("ALCOMD3")
            .buttons(MessageDialogButtons::OkCancelCustom(
                text.confirm.into(),
                text.continue_v3.into(),
            ))
            .show(move |confirmed| {
                let _ = sender.send(confirmed);
            });
        // Closing a fresh choice follows ordinary v3 startup. An already
        // confirmed transaction resumes before any source data can be created.
        if !receiver.await.unwrap_or(false) {
            return Ok(false);
        }
    }
    let helper = std::env::current_exe()?
        .parent()
        .context("installed program parent")?
        .join(format!(
            "{}{}",
            crate::alcomd3_config::handoff_config().runner_binary,
            std::env::consts::EXE_SUFFIX
        ));
    let mut staged = alcomd3_handoff::stage_no_source(candidate, &helper)?;
    let ready = alcomd3_handoff::wait_no_source_ack(&mut staged).await;
    if ready.is_err() {
        let _ = staged.child.kill();
        let _ = staged.child.wait();
    }
    ready?;
    // The helper waits for this process to exit before rechecking absence,
    // the installed v4 product and Core health, and submitting account proof.
    Ok(true)
}

pub(crate) fn no_source_confirmation_failure(app: &AppHandle) {
    app.dialog()
        .message(current_messages().failure)
        .title("ALCOMD3")
        .blocking_show();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prestart_confirmation_has_explicit_continue_and_confirm_in_all_supported_languages() {
        for locale in [
            "en-US", "de-DE", "fr-FR", "ja-JP", "ko-KR", "zh-CN", "zh-TW",
        ] {
            let text = messages(locale);
            assert!(!text.prompt.is_empty() && !text.failure.is_empty());
            assert!(!text.confirm.is_empty() && text.confirm != text.continue_v3);
            assert!(text.continue_v3.contains("ALCOMD3"));
        }
        assert_eq!(messages("zh_Hant_HK").confirm, messages("zh-TW").confirm);
        assert_eq!(messages("unknown").confirm, messages("en").confirm);
    }
}
