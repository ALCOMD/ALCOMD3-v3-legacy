//! The public check operation can succeed while reporting unhealthy database classifications.
use alcomd_application::{CheckClassification, StateCheckResult};
use alcomd_protocol::{METHOD_STATE_CHECK, Operation, OperationState};
use anyhow::{Context, Result, ensure};

pub(crate) fn require_healthy_state_check(operation: &Operation) -> Result<()> {
    ensure!(
        operation.kind == METHOD_STATE_CHECK
            && operation.state == OperationState::Succeeded
            && operation.error_code.is_none()
            && operation.diagnostic_id.is_none(),
        "Core health operation did not succeed"
    );
    let value = operation
        .result
        .as_ref()
        .context("Core health result is missing")?;
    let object = value
        .as_object()
        .context("Core health result must be an object")?;
    ensure!(
        object.len() == 2 && object.contains_key("integrity") && object.contains_key("foreignKeys"),
        "Core health result does not match the current public contract"
    );
    let result: StateCheckResult = serde_json::from_value(value.clone())?;
    ensure!(
        result.integrity == CheckClassification::Ok
            && result.foreign_keys == CheckClassification::Ok,
        "Core reported database integrity or foreign key issues"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn operation(result: Option<serde_json::Value>) -> Operation {
        Operation {
            operation_id: uuid::Uuid::new_v4().to_string(),
            kind: METHOD_STATE_CHECK.into(),
            state: OperationState::Succeeded,
            revision: 1,
            created_at_ms: 1,
            updated_at_ms: 2,
            started_at_ms: Some(1),
            completed_at_ms: Some(2),
            result,
            error_code: None,
            diagnostic_id: None,
            progress: None,
        }
    }
    fn result(
        integrity: CheckClassification,
        foreign_keys: CheckClassification,
    ) -> serde_json::Value {
        serde_json::to_value(StateCheckResult {
            integrity,
            foreign_keys,
        })
        .unwrap()
    }
    #[test]
    fn only_successful_state_check_with_both_ok_classifications_is_healthy() {
        let mut value = operation(Some(result(
            CheckClassification::Ok,
            CheckClassification::Ok,
        )));
        assert!(require_healthy_state_check(&value).is_ok());
        value.state = OperationState::Running;
        assert!(require_healthy_state_check(&value).is_err());
        value.state = OperationState::Succeeded;
        value.kind = "another.operation".into();
        assert!(require_healthy_state_check(&value).is_err());
    }
    #[test]
    fn completed_checks_with_detected_or_truncated_issues_are_not_healthy() {
        for issue in [
            CheckClassification::IssuesDetected,
            CheckClassification::IssuesTruncated,
        ] {
            assert!(
                require_healthy_state_check(&operation(Some(result(
                    issue,
                    CheckClassification::Ok
                ))))
                .is_err()
            );
            assert!(
                require_healthy_state_check(&operation(Some(result(
                    CheckClassification::Ok,
                    issue
                ))))
                .is_err()
            );
        }
    }
    #[test]
    fn missing_unknown_or_malformed_result_cannot_authorize_source_cleanup() {
        for value in [
            None,
            Some(serde_json::Value::Null),
            Some(json!(true)),
            Some(json!({"integrity":"ok"})),
            Some(json!({"integrity":"ok","foreignKeys":true})),
            Some(json!({"integrity":"unknown","foreignKeys":"ok"})),
            Some(json!({"integrity":"ok","foreignKeys":"ok","success":true})),
        ] {
            assert!(require_healthy_state_check(&operation(value)).is_err());
        }
    }
}
