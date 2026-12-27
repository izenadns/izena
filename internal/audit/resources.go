package audit

// Application domains declare their actions and permitted audit details here.
const parentDetailKey = "parent_provider"

var parentDetailFields = []string{parentDetailKey}

var resourceActions = []Action{
	ActionServerCreate,
	ActionServerUpdate,
	ActionServerTest,
	ActionServerDetach,
	ActionZoneCreate,
	ActionZoneUpdate,
	ActionZoneDelete,
	ActionRecordCreate,
	ActionRecordUpdate,
	ActionRecordDelete,
	ActionRRsetReplace,
	ActionRRsetDelete,
	ActionDNSSECUpdate,
	ActionZoneRectify,
	ActionZoneNotify,
	ActionZoneAXFR,
}

var resourceTargetFields = []string{"record_id", "record_name", "record_type", "rrset_name", "rrset_type"}
var resourceDetailFields = []string{"endpoint_id", "operation", "storage_confirmed", "zone_kind", "upstream_status", "test_code"}
