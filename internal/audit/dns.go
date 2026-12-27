package audit

const (
	ActionServerCreate Action = "server.create"
	ActionServerUpdate Action = "server.update"
	ActionServerTest   Action = "server.test"
	ActionServerDetach Action = "server.detach"
	ActionZoneCreate   Action = "zone.create"
	ActionZoneUpdate   Action = "zone.update"
	ActionZoneDelete   Action = "zone.delete"
	ActionRecordCreate Action = "record.create"
	ActionRecordUpdate Action = "record.update"
	ActionRecordDelete Action = "record.delete"
	ActionRRsetReplace Action = "rrset.replace"
	ActionRRsetDelete  Action = "rrset.delete"
	ActionDNSSECUpdate Action = "dnssec.update"
	ActionZoneRectify  Action = "zone.rectify"
	ActionZoneNotify   Action = "zone.notify"
	ActionZoneAXFR     Action = "zone.axfr"
)
