      package main
      import future.keywords
      
      policy := {
          "orgId": 28538,
          "policyId": "2a29e36e-a1a0-423e-ba26-bdaeea976dfa",
          "policyRevision": 1,
          "requestDate": request_date(time.now_ns()),
          "policyPassed" : count(deny) == 0,
          "issuesCount": count(deny), 
          "issues": MAX_SEVERITY_HIGH_Configurations | MAX_SEVERITY_HIGH_Secrets | MAX_SEVERITY_HIGH_Vulnerabilities | VULNERABILITIES
      }
      
      
deny contains reason if { MAX_SEVERITY_HIGH_Configurations[reason] }
deny contains reason if { MAX_SEVERITY_HIGH_Secrets[reason] }
deny contains reason if { MAX_SEVERITY_HIGH_Vulnerabilities[reason] }
deny contains reason if { VULNERABILITIES[reason] }
      
      MAX_SEVERITY_HIGH_Configurations contains issue if {
    some a, b
    input.configs.Results[a].Misconfigurations[b].Severity in  { "HIGH","CRITICAL" }

    msg = sprintf(
      "Found %s issues in infrastructure as code: %s: %s",
      [ input.configs.Results[a].Misconfigurations[b].Severity,
        input.configs.Results[a].Target,
        input.configs.Results[a].Misconfigurations[b].Title
      ] )
    
    issue := buildIssueJson(
        msg,
        "MAX_SEVERITY",
        4.0,
        input.configs.Results[a].Misconfigurations[b].ID,
        input.configs.Results[a].Misconfigurations[b].PrimaryURL,
        4.0,
        input.configs.Results[a].Misconfigurations[b].Severity,
    )           
}
MAX_SEVERITY_HIGH_Secrets contains issue if {
    some a, b
    input.secrets.Results[a].Secrets[b].Severity in { "HIGH","CRITICAL" }

    msg = sprintf(
      "Found %s issues in infrastructure as code: %s: %s",
      [ input.secrets.Results[a].Secrets[b].Severity,
        input.secrets.Results[a].Target,
        input.secrets.Results[a].Secrets[b].Title
      ] )
    
    issue := buildIssueJson(
        msg,
        "MAX_SEVERITY",
        4.0,
        input.secrets.Results[a].Secrets[b].RuleID,
        input.secrets.Results[a].Target,
        4.0,
        input.secrets.Results[a].Secrets[b].Severity,
    )           
}
MAX_SEVERITY_HIGH_Vulnerabilities contains issue if {
    some a
    input.vulnerabilities.matches[a].vulnerability.severity in { "High","Critical" }
    msg = sprintf(
        "Found %s software vulnerability: %s",
        [
            input.vulnerabilities.matches[a].vulnerability.severity,
            input.vulnerabilities.matches[a].vulnerability.id,
        ],
    )
    issue := buildIssueJson(
        msg,
        "MAX_SEVERITY",
        4.0,
        input.vulnerabilities.matches[a].vulnerability.id,
        input.vulnerabilities.matches[a].vulnerability.dataSource,
        4.0,
        input.vulnerabilities.matches[a].vulnerability.severity,
    )           
}
VULNERABILITIES contains issue if {
    some a, b
    input.vulnerabilities.matches[a].vulnerability.cvss[b].metrics.baseScore >= to_number("8.0")
    msg = sprintf(
        "Found %s software vulnerability: %s, baseScore: %.1f",
        [
            input.vulnerabilities.matches[a].vulnerability.severity,
            input.vulnerabilities.matches[a].vulnerability.id,
            input.vulnerabilities.matches[a].vulnerability.cvss[b].metrics.baseScore,
        ],
    )
    issue := buildIssueJson(
        msg,
        "CVSS",
        8.0,
        input.vulnerabilities.matches[a].vulnerability.id,
        input.vulnerabilities.matches[a].vulnerability.dataSource,
        input.vulnerabilities.matches[a].vulnerability.cvss[b].metrics.baseScore,
        input.vulnerabilities.matches[a].vulnerability.severity,
    )
}      
      
      ####################################################################
      ##                        HELPER FUNCTIONS                        ##
      ####################################################################
      request_date(now) := date_time if {
          current_date := time.date(now)
          current_time := time.clock(now)
          date_time := sprintf("%d-%d-%dT%d:%d:%d", [
              current_date[0],
              current_date[1],
              current_date[2],
              current_time[0],
              current_time[1],
              current_time[2],
          ])
      }

      buildIssueJson(
      	reference,
      	ruleType,
          apsSeverity,
      	id,
      	dataSource,
      	baseScore,
      	severity,
      ) := issueJson if {
      	issueJson := {
      		"msg": reference,
      		"ruleType": ruleType,
              "apsSeverity": apsSeverity,
      		"id": id,
      		"dataSource": dataSource,
      		"baseScore": baseScore,
      		"severity": severity,
      	}
      }
      