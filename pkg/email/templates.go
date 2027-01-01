package email

import (
	"bytes"
	"fmt"
	htmltmpl "html/template"
	"maps"
	"slices"
	"strings"
	texttmpl "text/template"
)

// Built-in email template identifiers.
const (
	TemplateVerifyEmail    = "verify_email"
	TemplateOrgInvite      = "org_invite"
	TemplatePasswordReset  = "password_reset"
	TemplateActionBlocked  = "action_blocked"
	TemplateRollbackFailed = "rollback_failed"
	TemplateQuotaWarning   = "quota_warning"
	TemplateAlert          = "alert"
	TemplateTest           = "test"
)

// Rendered holds the rendered subject and dual text/HTML bodies for an email.
type Rendered struct {
	Subject  string
	TextBody string
	HTMLBody string
}

type templateDetail struct {
	Key   string
	Value string
}

type templateView struct {
	Title        string
	Summary      string
	OrgName      string
	ActionLabel  string
	ActionURL    string
	ExpiresIn    string
	InviterName  string
	Role         string
	EventType    string
	RunID        string
	ActionID     string
	ToolName     string
	Reason       string
	ErrorMessage string
	Metric       string
	Current      string
	Limit        string
	Percent      string
	Message      string
	Details      []templateDetail
}

type compiledTemplate struct {
	subject string
	html    *htmltmpl.Template
	text    *texttmpl.Template
}

const htmlEmailShell = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{{.Title}}</title>
</head>
<body style="margin:0;padding:24px;background:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#18181b;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:8px;overflow:hidden;">
    <tr>
      <td style="padding:20px 24px;background:#18181b;color:#fafafa;font-size:15px;font-weight:600;letter-spacing:0.01em;">Agent-Undo</td>
    </tr>
    <tr>
      <td style="padding:24px;">
        <h1 style="margin:0 0 12px;font-size:20px;line-height:1.3;color:#18181b;">{{.Title}}</h1>
        <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#3f3f46;">{{.Summary}}</p>
        {{if .Message}}<p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#27272a;background:#f4f4f5;padding:12px 14px;border-radius:6px;">{{.Message}}</p>{{end}}
        {{if .Details}}
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:0 0 18px;border-collapse:collapse;font-size:13px;">
          {{range .Details}}
          <tr>
            <td style="padding:6px 10px;border-bottom:1px solid #e4e4e7;color:#71717a;width:36%;font-weight:500;">{{.Key}}</td>
            <td style="padding:6px 10px;border-bottom:1px solid #e4e4e7;color:#18181b;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">{{.Value}}</td>
          </tr>
          {{end}}
        </table>
        {{end}}
        {{if .ActionURL}}
        <p style="margin:20px 0;">
          <a href="{{.ActionURL}}" style="display:inline-block;padding:10px 18px;background:#18181b;color:#fafafa;text-decoration:none;border-radius:6px;font-size:14px;font-weight:500;">{{.ActionLabel}}</a>
        </p>
        <p style="margin:0 0 8px;font-size:12px;color:#71717a;word-break:break-all;">If the button does not work, copy and open this link: {{.ActionURL}}</p>
        {{end}}
        {{if .ExpiresIn}}<p style="margin:12px 0 0;font-size:12px;color:#71717a;">This link expires in {{.ExpiresIn}}.</p>{{end}}
      </td>
    </tr>
    <tr>
      <td style="padding:14px 24px;background:#fafafa;border-top:1px solid #e4e4e7;font-size:12px;color:#71717a;">
        Automated notification from Agent-Undo.
      </td>
    </tr>
  </table>
</body>
</html>`

const textEmailShell = `Agent-Undo — {{.Title}}

{{.Summary}}
{{if .Message}}
{{.Message}}
{{end}}{{if .Details}}
Details:
{{range .Details}}- {{.Key}}: {{.Value}}
{{end}}{{end}}{{if .ActionURL}}
{{.ActionLabel}}: {{.ActionURL}}
{{end}}{{if .ExpiresIn}}
This link expires in {{.ExpiresIn}}.
{{end}}`

var (
	baseHTMLTemplate = htmltmpl.Must(htmltmpl.New("shell").Parse(htmlEmailShell))
	baseTextTemplate = texttmpl.Must(texttmpl.New("shell").Parse(textEmailShell))

	compiledTemplates = map[string]compiledTemplate{
		TemplateVerifyEmail: {
			subject: "Verify your email address",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
		TemplateOrgInvite: {
			subject: "You have been invited to join an organization",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
		TemplatePasswordReset: {
			subject: "Reset your password",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
		TemplateActionBlocked: {
			subject: "Agent-Undo alert: action blocked",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
		TemplateRollbackFailed: {
			subject: "Agent-Undo alert: rollback failed",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
		TemplateQuotaWarning: {
			subject: "Agent-Undo alert: quota threshold reached",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
		TemplateAlert: {
			subject: "Agent-Undo alert",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
		TemplateTest: {
			subject: "Agent-Undo test notification",
			html:    baseHTMLTemplate,
			text:    baseTextTemplate,
		},
	}
)

var reservedViewKeys = map[string]bool{
	"title":         true,
	"summary":       true,
	"org_name":      true,
	"action_label":  true,
	"action_url":    true,
	"expires_in":    true,
	"inviter_name":  true,
	"role":          true,
	"event_type":    true,
	"run_id":        true,
	"action_id":     true,
	"tool_name":     true,
	"reason":        true,
	"error_message": true,
	"metric":        true,
	"current":       true,
	"limit":         true,
	"percent":       true,
	"message":       true,
}

// Render renders the named email template with data into subject, plain text,
// and auto-escaped HTML bodies. Unknown template names fall back to the generic
// alert template.
func Render(name string, data map[string]any) (Rendered, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	tpl, ok := compiledTemplates[key]
	if !ok {
		key = TemplateAlert
		tpl = compiledTemplates[TemplateAlert]
	}

	view, subject := buildTemplateView(key, tpl.subject, data)

	var textBuf bytes.Buffer
	if err := tpl.text.Execute(&textBuf, view); err != nil {
		return Rendered{}, fmt.Errorf("email: render text template %q: %w", key, err)
	}

	var htmlBuf bytes.Buffer
	if err := tpl.html.Execute(&htmlBuf, view); err != nil {
		return Rendered{}, fmt.Errorf("email: render html template %q: %w", key, err)
	}

	return Rendered{
		Subject:  subject,
		TextBody: strings.TrimSpace(textBuf.String()),
		HTMLBody: htmlBuf.String(),
	}, nil
}

// RenderMessage renders templateName with data and fills unset Subject,
// TextBody, and HTMLBody fields on base.
func RenderMessage(base Message, templateName string, data map[string]any) (Message, error) {
	rendered, err := Render(templateName, data)
	if err != nil {
		return Message{}, err
	}

	if strings.TrimSpace(base.Subject) == "" {
		base.Subject = rendered.Subject
	}
	if base.TextBody == "" {
		base.TextBody = rendered.TextBody
	}
	if base.HTMLBody == "" {
		base.HTMLBody = rendered.HTMLBody
	}

	return base, nil
}

func buildTemplateView(key, defaultSubject string, data map[string]any) (templateView, string) {
	view := templateView{
		Title:        stringField(data, "title"),
		Summary:      stringField(data, "summary"),
		OrgName:      stringField(data, "org_name"),
		ActionLabel:  stringField(data, "action_label"),
		ActionURL:    stringField(data, "action_url"),
		ExpiresIn:    stringField(data, "expires_in"),
		InviterName:  stringField(data, "inviter_name"),
		Role:         stringField(data, "role"),
		EventType:    stringField(data, "event_type"),
		RunID:        stringField(data, "run_id"),
		ActionID:     stringField(data, "action_id"),
		ToolName:     stringField(data, "tool_name"),
		Reason:       stringField(data, "reason"),
		ErrorMessage: stringField(data, "error_message"),
		Metric:       stringField(data, "metric"),
		Current:      stringField(data, "current"),
		Limit:        stringField(data, "limit"),
		Percent:      stringField(data, "percent"),
		Message:      stringField(data, "message"),
	}

	subject := defaultSubject
	switch key {
	case TemplateVerifyEmail:
		if view.Title == "" {
			view.Title = "Verify your email address"
		}
		if view.Summary == "" {
			view.Summary = "Confirm your email address to activate your Agent-Undo account."
		}
		if view.ActionLabel == "" {
			view.ActionLabel = "Verify email"
		}

	case TemplateOrgInvite:
		if view.OrgName != "" {
			subject = "Invitation to join " + view.OrgName
		}
		if view.Title == "" {
			view.Title = "Organization invitation"
		}
		if view.Summary == "" {
			view.Summary = inviteSummary(view.InviterName, view.OrgName, view.Role)
		}
		if view.ActionLabel == "" {
			view.ActionLabel = "Accept invitation"
		}

	case TemplatePasswordReset:
		if view.Title == "" {
			view.Title = "Reset your password"
		}
		if view.Summary == "" {
			view.Summary = "Use the link below to choose a new password. If you did not request this, you can safely ignore this message."
		}
		if view.ActionLabel == "" {
			view.ActionLabel = "Reset password"
		}

	case TemplateActionBlocked:
		if view.ToolName != "" {
			subject = "Agent-Undo alert: blocked " + view.ToolName
		}
		if view.Title == "" {
			view.Title = "Action blocked"
		}
		if view.Summary == "" {
			view.Summary = "A policy rule blocked an agent tool invocation."
		}
		view.Details = appendDetail(view.Details, "Tool", view.ToolName)
		view.Details = appendDetail(view.Details, "Run ID", view.RunID)
		view.Details = appendDetail(view.Details, "Action ID", view.ActionID)
		view.Details = appendDetail(view.Details, "Reason", view.Reason)

	case TemplateRollbackFailed:
		if view.RunID != "" {
			subject = "Agent-Undo alert: rollback failed for run " + view.RunID
		}
		if view.Title == "" {
			view.Title = "Rollback failed"
		}
		if view.Summary == "" {
			view.Summary = "One or more actions could not be rolled back automatically and may require manual review."
		}
		view.Details = appendDetail(view.Details, "Run ID", view.RunID)
		view.Details = appendDetail(view.Details, "Error", view.ErrorMessage)

	case TemplateQuotaWarning:
		if view.Metric != "" && view.Percent != "" {
			subject = fmt.Sprintf("Agent-Undo alert: %s reached %s%% of quota", view.Metric, view.Percent)
		}
		if view.Title == "" {
			view.Title = "Quota threshold reached"
		}
		if view.Summary == "" {
			view.Summary = "Your organization is approaching or has reached a plan usage threshold."
		}
		view.Details = appendDetail(view.Details, "Metric", view.Metric)
		view.Details = appendDetail(view.Details, "Current Usage", view.Current)
		view.Details = appendDetail(view.Details, "Plan Limit", view.Limit)
		if view.Percent != "" {
			view.Details = appendDetail(view.Details, "Utilization", view.Percent+"%")
		}

	case TemplateTest:
		if view.Title == "" {
			view.Title = "Test notification"
		}
		if view.Summary == "" {
			view.Summary = "Your Agent-Undo email notification channel is configured and delivering messages."
		}

	default:
		if view.EventType != "" {
			subject = "Agent-Undo alert: " + view.EventType
		}
		if view.Title == "" {
			if view.EventType != "" {
				view.Title = view.EventType
			} else {
				view.Title = "Alert notification"
			}
		}
		if view.Summary == "" {
			view.Summary = "Agent-Undo emitted an event matching one of your alert rules."
		}
		view.Details = appendDetail(view.Details, "Event Type", view.EventType)
		view.Details = appendDetail(view.Details, "Tool", view.ToolName)
		view.Details = appendDetail(view.Details, "Run ID", view.RunID)
		view.Details = appendDetail(view.Details, "Action ID", view.ActionID)
		view.Details = appendDetail(view.Details, "Error", view.ErrorMessage)
	}

	view.Details = appendDetail(view.Details, "Organization", view.OrgName)
	for _, k := range slices.Sorted(maps.Keys(data)) {
		if reservedViewKeys[strings.ToLower(k)] {
			continue
		}

		if val := strings.TrimSpace(fmt.Sprint(data[k])); val != "" && val != "<nil>" {
			view.Details = append(view.Details, templateDetail{
				Key:   k,
				Value: val,
			})
		}
	}

	if view.ActionLabel == "" {
		view.ActionLabel = "Open dashboard"
	}

	return view, subject
}

func inviteSummary(inviter, orgName, role string) string {
	actor := "A team member"
	if inviter != "" {
		actor = inviter
	}

	target := "an organization"
	if orgName != "" {
		target = orgName
	}

	if role != "" {
		return fmt.Sprintf("%s invited you to join %s as %s.", actor, target, role)
	}

	return fmt.Sprintf("%s invited you to join %s.", actor, target)
}

func stringField(data map[string]any, key string) string {
	if data == nil {
		return ""
	}

	val, ok := data[key]
	if !ok || val == nil {
		return ""
	}

	return strings.TrimSpace(fmt.Sprint(val))
}

func appendDetail(details []templateDetail, key, value string) []templateDetail {
	if strings.TrimSpace(value) == "" {
		return details
	}

	return append(details, templateDetail{
		Key:   key,
		Value: value,
	})
}
