"""SYNTHETIC cloud audit-log fixtures, written to the field names of each provider's documented export format. No real tenant, account or person:
addresses are from the documentation ranges (RFC 5737), domains end in .test, account ids are placeholders."""
import json

SPRAY_IP = "203.0.113.50"
OK_IP = "198.51.100.7"


def _ct(name, t, *, user="arn:aws:iam::111122223333:user/alice", utype="IAMUser", ip=OK_IP, err=None, rp=None, extra=None, mfa=None):
    r = {"eventVersion": "1.09", "userIdentity": {"type": utype, "arn": user, "accountId": "111122223333"}, "eventTime": t,
         "eventSource": "iam.amazonaws.com" if name not in ("ConsoleLogin", "StopLogging", "DeleteTrail") else
         ("signin.amazonaws.com" if name == "ConsoleLogin" else "cloudtrail.amazonaws.com"),
         "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": ip, "userAgent": "aws-cli/2.15 synthetic", "requestParameters": rp,
         "responseElements": None, "recipientAccountId": "111122223333"}
    if err:
        r["errorCode"] = err
    if mfa is not None:
        r["userIdentity"]["sessionContext"] = {"attributes": {"mfaAuthenticated": "true" if mfa else "false"}}
    r.update(extra or {})
    return r


def cloudtrail() -> bytes:
    recs = []
    for i in range(6):                                                    # spray: 6 accounts failing from one address, then a success from it
        recs.append(_ct("ConsoleLogin", f"2026-03-05T10:00:{i:02d}Z", user=f"arn:aws:iam::111122223333:user/u{i}", ip=SPRAY_IP,
                        extra={"responseElements": {"ConsoleLogin": "Failure"}, "errorMessage": "Failed authentication",
                               "additionalEventData": {"MFAUsed": "No"}}))
    recs.append(_ct("ConsoleLogin", "2026-03-05T10:01:00Z", user="arn:aws:iam::111122223333:user/u3", ip=SPRAY_IP,
                    extra={"responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "No"}}))
    recs.append(_ct("ConsoleLogin", "2026-03-05T09:00:00Z", extra={"responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "Yes"}}))
    recs.append(_ct("ConsoleLogin", "2026-03-05T11:00:00Z", user="arn:aws:iam::111122223333:root", utype="Root",
                    extra={"responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "Yes"}}))
    recs.append(_ct("CreateUser", "2026-03-05T11:02:00Z", user="arn:aws:iam::111122223333:root", utype="Root", rp={"userName": "backup-svc"}))
    recs.append(_ct("AttachUserPolicy", "2026-03-05T11:03:00Z", rp={"userName": "backup-svc", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    recs.append(_ct("CreateAccessKey", "2026-03-05T11:04:00Z", rp={"userName": "backup-svc"}))
    recs.append(_ct("StopLogging", "2026-03-05T11:05:00Z", rp={"name": "org-trail"}))
    recs.append(_ct("DescribeInstances", "2026-03-05T11:06:00Z", extra={"eventSource": "ec2.amazonaws.com"}))
    for i in range(20):
        recs.append(_ct("ListBuckets", f"2026-03-05T11:10:{i:02d}Z", user="arn:aws:sts::111122223333:assumed-role/dev/bob", utype="AssumedRole",
                        err="AccessDenied", extra={"eventSource": "s3.amazonaws.com"}))
    return json.dumps({"Records": recs}).encode()


def entra_signin() -> bytes:
    rows = []
    for i in range(4):
        rows.append({"id": f"s{i}", "createdDateTime": f"2026-03-06T08:00:{i:02d}Z", "userPrincipalName": "carol@contoso.test", "appDisplayName": "Office 365",
                     "ipAddress": "192.0.2.10", "clientAppUsed": "Browser", "status": {"errorCode": 500121, "failureReason": "Authentication failed during strong authentication request."},
                     "authenticationRequirement": "multiFactorAuthentication", "location": {"countryOrRegion": "ZZ"}})
    rows.append({"id": "s9", "createdDateTime": "2026-03-06T08:05:00Z", "userPrincipalName": "dave@contoso.test", "appDisplayName": "Azure Portal",
                 "ipAddress": "192.0.2.11", "status": {"errorCode": 0}, "authenticationRequirement": "singleFactorAuthentication"})
    rows.append({"id": "s10", "createdDateTime": "2026-03-06T08:06:00Z", "userPrincipalName": "erin@contoso.test", "appDisplayName": "Azure Portal",
                 "ipAddress": "192.0.2.12", "status": {"errorCode": 0}, "authenticationRequirement": "multiFactorAuthentication"})
    return json.dumps({"value": rows}).encode()


def entra_audit() -> bytes:
    return "\n".join(json.dumps(r) for r in [
        {"id": "a1", "activityDateTime": "2026-03-06T09:00:00Z", "activityDisplayName": "Add member to role", "category": "RoleManagement", "result": "success",
         "initiatedBy": {"user": {"userPrincipalName": "dave@contoso.test", "ipAddress": "192.0.2.11"}},
         "targetResources": [{"displayName": "Global Administrator", "userPrincipalName": None}]},
        {"id": "a2", "activityDateTime": "2026-03-06T09:01:00Z", "activityDisplayName": "Update user", "category": "UserManagement", "result": "success",
         "initiatedBy": {"user": {"userPrincipalName": "dave@contoso.test"}}, "targetResources": [{"userPrincipalName": "erin@contoso.test"}]},
    ]).encode()


def okta() -> bytes:
    ev = []
    for i in range(3):
        ev.append({"uuid": f"o{i}", "published": f"2026-03-07T12:00:{i:02d}.123Z", "eventType": "user.mfa.okta_verify.deny_push", "displayMessage": "User rejected Okta push verify",
                   "actor": {"alternateId": "frank@example.test", "type": "User"}, "client": {"ipAddress": "203.0.113.9"}, "outcome": {"result": "FAILURE"}})
    ev.append({"uuid": "o9", "published": "2026-03-07T12:05:00.000Z", "eventType": "user.account.privilege.grant", "displayMessage": "Grant user privilege",
               "actor": {"alternateId": "admin@example.test", "type": "User"}, "client": {"ipAddress": "203.0.113.10"}, "outcome": {"result": "SUCCESS"},
               "target": [{"alternateId": "frank@example.test", "displayName": "Frank"}]})
    return json.dumps(ev).encode()


def gcp() -> bytes:
    return "\n".join(json.dumps(r) for r in [
        {"protoPayload": {"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": "logging.googleapis.com",
                          "methodName": "google.logging.v2.ConfigServiceV2.DeleteSink", "authenticationInfo": {"principalEmail": "ops@example.test"},
                          "requestMetadata": {"callerIp": "198.51.100.20"}, "resourceName": "projects/p/sinks/audit"},
         "timestamp": "2026-03-08T07:00:00.123456789Z", "logName": "projects/p/logs/cloudaudit.googleapis.com%2Factivity"},
        {"protoPayload": {"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": "cloudresourcemanager.googleapis.com",
                          "methodName": "SetIamPolicy", "authenticationInfo": {"principalEmail": "ops@example.test"},
                          "requestMetadata": {"callerIp": "198.51.100.20"}, "resourceName": "projects/p"},
         "timestamp": "2026-03-08T07:01:00Z"},
    ]).encode()


def workspace() -> bytes:
    return json.dumps({"kind": "admin#reports#activities", "items": [
        {"kind": "admin#reports#activity", "id": {"time": "2026-03-09T06:00:00.000Z", "applicationName": "login"}, "actor": {"email": "gina@example.test"},
         "ipAddress": "203.0.113.30", "events": [{"type": "login", "name": "login_success", "parameters": [{"name": "login_challenge_method", "multiValue": ["password"]}]}]},
        {"kind": "admin#reports#activity", "id": {"time": "2026-03-09T06:10:00.000Z", "applicationName": "admin"}, "actor": {"email": "gina@example.test"},
         "events": [{"type": "DELEGATED_ADMIN_SETTINGS", "name": "ASSIGN_ROLE", "parameters": [{"name": "ROLE_NAME", "value": "_SEED_ADMIN_ROLE"},
                                                                                              {"name": "USER_EMAIL", "value": "hal@example.test"}]}]},
    ]}).encode()


def azure_activity() -> bytes:
    return json.dumps([{"eventTimestamp": "2026-03-10T05:00:00Z", "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
                        "status": {"value": "Succeeded"}, "caller": "ivan@contoso.test", "callerIpAddress": "192.0.2.40",
                        "resourceId": "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/roleAssignments/x",
                        "category": {"value": "Administrative"}}]).encode().replace(b"Microsoft.Authorization/roleAssignments/write",
                                                                                     b"microsoft.authorization/roleassignments/write")


def m365_json() -> bytes:
    return json.dumps([
        {"CreationTime": "2026-03-11T04:00:00", "Id": "m1", "Operation": "New-InboxRule", "Workload": "Exchange", "UserId": "judy@contoso.test",
         "ClientIP": "192.0.2.50:51234", "ResultStatus": "True", "ObjectId": "judy@contoso.test\\fwd",
         "Parameters": [{"Name": "Name", "Value": "."}, {"Name": "ForwardTo", "Value": "drop@exfil.test"}, {"Name": "DeleteMessage", "Value": "True"}]},
        {"CreationTime": "2026-03-11T04:01:00", "Id": "m2", "Operation": "UserLoggedIn", "Workload": "AzureActiveDirectory", "UserId": "judy@contoso.test",
         "ClientIP": "192.0.2.50", "ResultStatus": "Success"},
        {"CreationTime": "2026-03-11T04:02:00", "Id": "m3", "Operation": "MailItemsAccessed", "Workload": "Exchange", "UserId": "judy@contoso.test",
         "ResultStatus": "Succeeded"},
    ]).encode()


def m365_csv() -> bytes:
    import csv
    import io
    s = io.StringIO()
    w = csv.writer(s)
    w.writerow(["CreationDate", "UserIds", "Operations", "AuditData"])
    w.writerow(["2026-03-11T05:00:00.0000000Z", "kim@contoso.test", "Set-Mailbox", json.dumps(
        {"CreationTime": "2026-03-11T05:00:00", "Operation": "Set-Mailbox", "Workload": "Exchange", "UserId": "kim@contoso.test", "ResultStatus": "True",
         "Parameters": [{"Name": "Identity", "Value": "kim"}, {"Name": "ForwardingSmtpAddress", "Value": "smtp:out@exfil.test"}]})])
    w.writerow(["2026-03-11T05:01:00.0000000Z", "kim@contoso.test", "Broken", "{not json"])
    return s.getvalue().encode()


BENIGN = json.dumps({"Records": [_ct("DescribeInstances", "2026-03-05T11:06:00Z", extra={"eventSource": "ec2.amazonaws.com"}, mfa=True),
                                 _ct("ConsoleLogin", "2026-03-05T09:00:00Z", extra={"responseElements": {"ConsoleLogin": "Success"},
                                                                                     "additionalEventData": {"MFAUsed": "Yes"}})]}).encode()
