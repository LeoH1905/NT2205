package marketplace.authz

default allow = false

allow if {
    authenticated
    audience_match
    relation_valid
    state_allows
}

authenticated if {
    input.subject.id != ""
    input.subject.token_valid == true
}

audience_match if {
    input.subject.aud == input.resource.target_service
}

# Chống BOLA và Cross-tenant access
relation_valid if {
    input.subject.role == "buyer"
    input.subject.id == input.resource.buyer_id
    input.action in ["read", "create", "cancel"]
}

relation_valid if {
    input.subject.role == "seller"
    input.subject.tenant_id == input.resource.seller_id
    input.action in ["read", "fulfill", "refund"]
}

relation_valid if {
    input.subject.role == "payment_service"
    input.action in ["authorize", "capture"]
}

# Máy trạng thái giao dịch (State Machine)
state_allows if {
    input.action == "create"
    input.resource.state == "CREATED"
}

state_allows if {
    input.action == "read"
}

state_allows if {
    input.action == "authorize"
    input.resource.state == "PAYMENT_PENDING"
}

state_allows if {
    input.action == "capture"
    input.resource.state == "AUTHORIZED"
}

state_allows if {
    input.action == "cancel"
    input.resource.state in ["CREATED", "PAYMENT_PENDING", "AUTHORIZED"]
}

state_allows if {
    input.action == "refund"
    input.resource.state in ["CAPTURED", "COMPLETED"]
}

state_allows if {
    input.action == "fulfill"
    input.resource.state == "CAPTURED"
}