import fnmatch
import re
import tomllib
from pathlib import Path


DASHBOARD_PUBLIC_PATH = Path(__file__).resolve().parents[1] / "dashboard/public"


def test_every_dashboard_file_is_included_in_the_package():
    # pyproject.toml's package-data decides which files a pip install gets;
    # a file it misses works from a clone but is absent once installed.
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    patterns = tomllib.loads(pyproject.read_text(encoding="utf-8"))["tool"]["setuptools"][
        "package-data"
    ]["dashboard"]

    missing = [
        path.name
        for path in sorted(DASHBOARD_PUBLIC_PATH.iterdir())
        if path.is_file()
        and not any(fnmatch.fnmatch(f"public/{path.name}", pattern) for pattern in patterns)
    ]

    assert missing == []


def test_all_dashboard_html_pages_use_shared_branding_and_tablet_viewport():
    pages = sorted(DASHBOARD_PUBLIC_PATH.glob("*.html"))

    assert pages
    for page in pages:
        html = page.read_text(encoding="utf-8")
        assert 'name="viewport" content="width=device-width, initial-scale=1"' in html
        assert 'href="/assets/qyleron_logo.png"' in html
        assert "Echidra" in html


def test_dashboard_uses_shared_stylesheet_and_banner_header():
    html = (DASHBOARD_PUBLIC_PATH / "index.html").read_text(encoding="utf-8")
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert 'href="/dashboard.css"' in html
    assert 'src="/assets/Qyleron_Banner.png"' in html
    assert '<div class="product-name">Echidra OSS</div>' in html
    assert "@media (max-width: 768px)" in css


def test_dashboard_exposes_security_overview_without_filters():
    html = (DASHBOARD_PUBLIC_PATH / "index.html").read_text(encoding="utf-8")

    assert "Active Threats" in html
    assert "Low Risk Sessions" in html
    assert "Warnings" in html
    assert "Total Events" in html
    assert "Recent Security Events" in html
    assert "Apply Filters" not in html
    assert "Clear" not in html


def test_dashboard_map_and_events_are_backed_by_live_api_calls():
    html = (DASHBOARD_PUBLIC_PATH / "index.html").read_text(encoding="utf-8")

    assert 'id="attackOriginMap"' in html
    assert "L.map(container" in html
    assert "L.circle([lat, lon]" in html
    assert "L.circleMarker([lat, lon]" in html
    assert 'fetchJSON("/reports/summary")' in html
    assert 'fetchJSON("/classifier/runs?limit=8")' in html
    # The old static mock dataset must be gone.
    assert "attackOrigins" not in html
    assert "Moscow" not in html


def test_personas_page_uses_shared_styles_and_form_sections():
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")

    assert "<style>" not in html
    assert 'href="/dashboard.css"' in html
    assert 'href="/assets/qyleron_logo.png"' in html
    for section in ["Identity", "Deception", "Alerts for this decoy (optional)"]:
        assert section in html
    for view in ["Configuration", "Analytics"]:
        assert view in html
    assert "buildPersonaRow" in html
    assert "persona-config-form" in html
    assert "analyticsPlaceholder" in html
    assert "initCustomSelects" in html
    assert "custom-select" in html


def test_sessions_page_uses_shared_styles_and_session_table_columns():
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")

    assert "<style>" not in html
    assert 'href="/dashboard.css"' in html
    for heading in [
        "Time",
        "Source IP",
        "Country",
        "Persona",
        "Protocol",
        "Actor",
        "Risk",
        "Intent",
    ]:
        assert f">{heading}<" in html
    assert ">Report<" not in html
    assert "Export CSV" in html
    assert "data-session-row" in html
    assert "Analyst Recommendation" not in html


def test_sessions_page_is_backed_by_live_api_calls():
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")

    assert "/classifier/runs?from_ts=" in html
    assert "to_ts=" in html
    assert "fetchJSON(`/sessions/${sessionId}/events`)" in html
    # The old static mock dataset must be gone.
    assert "sess-1048" not in html
    assert "185.234.219.x" not in html


def test_sessions_page_server_side_filters_by_date_range_not_client_side():
    """A flat limit=500 fetch filtered client-side would silently drop
    older in-range sessions once the honeypot has more than 500 total --
    the range must be sent to the server, and truncation must be visible
    rather than presenting a capped result as if it were complete -- with a
    way to load the older sessions beyond the cap."""
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")

    assert "async function loadSessions(from, to, { background = false } = {})" in html
    assert 'id="loadOlderBar"' in html
    assert "runs.length >= SESSIONS_FETCH_LIMIT" in html
    assert "&offset=${loadedRunCount}" in html


def test_sessions_page_exports_classification_status_without_a_redundant_risk_badge():
    """classification_status is still captured and exported in the CSV
    Status column, but the Risk column no longer crams a second "Partial"
    badge next to the risk-level badge -- that read as an unexplained
    second label stacked under Risk, not a status column of its own."""
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")

    assert "run.classification_status" in html
    assert 'session.classificationStatus === "complete" ? "Complete" : "Partial"' in html
    assert '"Status"' in html
    assert 'session.classificationStatus !== "complete"' not in html
    assert ">Partial<" not in html


def test_sessions_and_analytics_range_pickers_cannot_produce_an_inverted_range():
    for page in ("sessions.html", "analytics.html"):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")

        assert "function syncRangeConstraints" in html, page
        # The calendar itself must be constrained (native min/max), not just
        # validated after the fact.
        assert "toDateInput.min = fromDateInput.value" in html, page
        assert "fromDateInput.max = toDateInput.value" in html, page
        # Hour dropdowns must be mutually constrained when the range is a
        # single day, not left free to produce an inverted same-day range.
        assert "HOUR_OPTIONS.filter(({ hour }) => hour <= upperBound)" in html, page
        assert "HOUR_OPTIONS.filter(({ hour }) => hour >= lowerBound)" in html, page
        assert 'addEventListener("change", syncRangeConstraints)' in html, page


def test_sessions_and_analytics_csv_export_neutralizes_formula_injection():
    """top_commands/session fields can contain raw attacker-typed honeypot
    input (e.g. a 'command' starting with =/+/-/@) -- exporting it verbatim
    would let it execute as a live formula when opened in a spreadsheet."""
    for page in ("sessions.html", "analytics.html"):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")

        assert "function sanitizeCsvCell" in html, page
        assert "/^[=+\\-@\\t\\r]/.test(stringValue)" in html, page
        # downloadCsv must actually route every cell through the sanitizer,
        # not just define it unused.
        assert "sanitizeCsvCell(value).replaceAll" in html, page


def test_analytics_blocklist_export_uses_the_applied_range():
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")

    assert 'id="exportBlocklistButton"' in html
    assert "/analytics/blocklist?from_ts=" in html
    # The range the page is showing, not unapplied picker edits.
    assert "const { from, to } = currentRange;" in html
    assert "currentRange = { from, to };" in html
    assert "echidra-blocklist_${dateRangeSuffix()}.txt" in html
    assert "No public attacker IPs in this range" in html


def test_dashboard_pages_use_in_page_notices_not_browser_popups():
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".dashboard-notice {" in css
    assert ".dashboard-notice.notice-error {" in css

    for page in (
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert "function showNotice(message, options)" in html, page
        assert 'notice.setAttribute("aria-live", "polite");' in html, page
        assert "alert(" not in html.replace("browser's alert()", ""), page


def test_forms_use_dashboard_validation_not_browser_bubbles():
    auth_html = (DASHBOARD_PUBLIC_PATH / "auth.html").read_text(encoding="utf-8")
    assert '<form id="loginForm" class="auth-form" novalidate>' in auth_html
    assert '<form id="signupForm" class="auth-form hidden" novalidate>' in auth_html

    personas_html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    assert personas_html.count('autocomplete="off" novalidate>') == 2
    assert 'statusEl.textContent = "Enter a display name.";' in personas_html


def test_auth_page_wording_and_server_messages_are_shown_cleanly():
    html = (DASHBOARD_PUBLIC_PATH / "auth.html").read_text(encoding="utf-8")

    # "Log In"/"Sign Up" are verbs; "Login"/"Signup" are nouns, not button labels.
    assert '<button type="submit" class="btn" id="loginButton">Log In</button>' in html
    assert '<button type="submit" class="btn" id="signupButton">Sign Up</button>' in html
    assert ">Login<" not in html and ">Signup<" not in html
    assert "Please " not in html
    # Pydantic's "Value error, " prefix never reaches the user.
    assert 'detail.replace(/^Value error, /, "")' in html


def test_login_returns_only_to_same_site_dashboard_pages():
    html = (DASHBOARD_PUBLIC_PATH / "auth.html").read_text(encoding="utf-8")

    assert "window.location.assign(safeNextPath())" in html
    assert 'window.location.assign("/dashboard")' not in html
    # Open-redirect guards: only /dashboard paths, no protocol-relative or
    # backslash tricks that browsers treat as another host.
    assert 'next.startsWith("/dashboard/")' in html
    assert 'next.includes("//")' in html
    assert 'next.includes("\\\\")' in html


def test_empty_states_tell_a_new_user_what_happens_next():
    index_html = (DASHBOARD_PUBLIC_PATH / "index.html").read_text(encoding="utf-8")
    assert "No attacker activity yet." in index_html
    assert "<code>echidra status</code>" in index_html

    sessions_html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")
    assert "New sessions appear here as soon as someone connects to a decoy." in sessions_html

    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    assert "No findings yet. Attacker sessions are grouped into findings" in intelligence_html


def test_dashboard_css_replaces_native_scrollbars_spinners_and_autofill():
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert "scrollbar-width: thin;" in css
    assert "*::-webkit-scrollbar-thumb {" in css
    assert 'input[type="number"]::-webkit-inner-spin-button' in css
    assert "input:-webkit-autofill" in css


def test_analytics_page_is_backed_by_live_api_calls():
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")

    assert "fetchJSON(" in html
    assert "/analytics/summary?from_ts=" in html
    # Intent tiles must reflect the classifier's real Intent values, not
    # invented labels that can never actually be produced.
    assert 'id="intentDataAccess"' in html
    assert 'id="intentInteractiveOperation"' in html
    # The old synthetic data generator must be gone.
    assert "generateSyntheticEvents" not in html
    assert "mulberry32" not in html
    assert "Persistence Setup" not in html
    assert "Scanner Validation" not in html


def test_alerts_page_history_table_distinguishes_channel():
    """A persona routed to Slack (or both) must be visibly distinguishable
    from an email alert in the dispatch history, not just silently absent."""
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert ">Channel<" in html
    assert '{slack: "Slack", both: "Slack + Email"}[ev.channel] || "Email"' in html


def test_alerts_page_test_email_tests_what_is_on_screen():
    """Send Test Email saves the form first, then sends with it, so there's
    no "save first" rule and the result always matches what's on screen."""
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert "if (!(await saveAlertConfig(buildAlertConfigPayload(), null))) {" in html
    assert html.index("await saveAlertConfig(buildAlertConfigPayload(), null)") < html.index(
        'var r = await fetch("/alerts/test", { method: "POST" });'
    )
    assert "You have unsaved changes" not in html
    assert "savedFormState" not in html


def test_alerts_page_says_a_test_is_sending_and_names_a_saved_configuration():
    """A test can take seconds, so the page says so at once; the notice stays
    until the result replaces it."""
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert 'showNotice("Sending a test email. This can take a few seconds.", { persist: true });' in html
    assert 'showNotice("Sending a test message to Slack. This can take a few seconds.", { persist: true });' in html
    assert "if (!options.persist) timer = setTimeout(dismiss" in html
    # The result replaces its own "Sending…" notice, not some other one.
    assert "{ success: true, replace: emailSending }" in html
    assert "{ error: true, replace: emailSending }" in html
    assert "{ success: true, replace: slackSending }" in html
    assert '? "Saved Configuration."' in html
    assert "Can't reach Echidra. Check your connection or SSH tunnel" in html


def test_every_dashboard_page_confirms_logout_with_an_in_page_modal():
    """window.confirm() is a native dialog that some browser contexts (eg. a
    sandboxed iframe without allow-modals) suppress outright, so clicking
    Logout would silently do nothing -- an in-page modal always renders
    regardless of that, and every dashboard page must wire it the same way."""
    pages = [
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ]
    for page in pages:
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")

        assert "window.confirm" not in html, page
        assert 'id="logoutConfirmModal"' in html, page
        assert 'class="modal-backdrop"' in html, page
        assert 'id="logoutConfirmBtn"' in html, page
        assert 'id="logoutCancelBtn"' in html, page
        assert '"click", openLogoutConfirm' in html, page
        assert '"click", performLogout' in html, page
        # Clicking the backdrop itself, and pressing Escape, must also close
        # the modal -- not just the explicit Cancel/close button.
        assert "event.target === logoutConfirmModal" in html, page
        assert 'event.key === "Escape"' in html, page


def test_every_dashboard_page_goes_to_sign_in_when_signed_out():
    """When a sign-in ends, the next request answers 401; every page sends
    the user to the sign-in page, which returns them to that page."""
    pages = [
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ]
    for page in pages:
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")

        assert "if (response.status === 401) {" in html, page
        assert 'window.location.assign("/auth?" + new URLSearchParams({ next: window.location.pathname + window.location.search }));' in html, page
        # Set up before the page's own requests, so all of them are covered.
        assert html.index("window.fetch = function") < html.index('fetch("/'), page


def test_notices_stack_and_stay_long_enough_to_read():
    """A quick second action must not hide the first message: notices stack
    (newest at the bottom, at most four), stay 5 s (errors 9 s), wait while
    hovered and can be closed."""
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".dashboard-notices {" in css
    assert ".notice-close {" in css

    for page in (
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert 'stack.className = "dashboard-notices";' in html, page
        assert "while (stack.children.length > 4) stack.firstChild.remove();" in html, page
        assert "options.error ? 9000 : 5000" in html, page
        assert 'notice.addEventListener("mouseenter", function() { clearTimeout(timer); });' in html, page
        assert 'closeBtn.addEventListener("click", dismiss);' in html, page


def test_alerts_page_says_whether_any_alert_will_be_sent():
    """Recipients are set per decoy on the Personas page, so the Alerts page
    can look complete while nothing is ever sent; it says so, using the same
    rules real alerts use."""
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert '<div class="alerts-howto">' in html
    assert 'Every decoy uses them; a decoy can have its own on the <a href="/dashboard/personas">Personas</a> page.' in html
    assert 'id="alertsStatus" role="status"' in html
    assert 'fetch("/persona-configs")' in html
    assert '(c.alert_routing_level === "email" || c.alert_routing_level === "both") && c.contact_email' in html
    assert '(c.alert_routing_level === "slack" || c.alert_routing_level === "both") && c.slack_webhook' in html
    # Every decoy without its own recipient uses Send alerts to.
    assert "if (defaultEmail) addRoute(defaultEmail, defaultLabel);" in html
    assert "No alerts will be sent yet. Enter Send alerts to below." in html
    assert "Alerts are off, so none are sent." in html
    # One line per destination, built from text nodes (decoy ids and
    # addresses are never parsed as HTML).
    assert 'statusEl.append("✓ Alerts go to:");' in html
    assert 'line.className = "alerts-route";' in html
    assert 'name.textContent = destination + ": ";' in html
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".alerts-howto a {\n  color: #8ab4f8;" in css


def test_each_alert_channel_is_set_up_in_one_place():
    """One Alerts form: an Email section and a Slack section, each with its
    test next to it; no tabs, and no second Slack field anywhere."""
    alerts = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")
    assert '<h2 class="alerts-channel-title">Email</h2>' in alerts
    assert '<h2 class="alerts-channel-title">Slack <span class="alerts-channel-optional">(optional)</span></h2>' in alerts
    assert '<label class="form-label" for="defaultContactEmail">Send alerts to</label>' in alerts
    assert '<label class="form-label" for="defaultSlackWebhook">Webhook URL</label>' in alerts
    assert 'var webhook = document.getElementById("defaultSlackWebhook").value.trim();' in alerts
    assert 'default_contact_email: document.getElementById("defaultContactEmail").value.trim() || null,' in alerts
    assert '"Test email sent to " + (sent.recipient || "your address") + "."' in alerts
    for gone in ("emailTabBtn", "slackTabBtn", "slackView", "slackTestWebhook", "Slack routing is configured per-persona"):
        assert gone not in alerts, gone

    # History is one list with a channel filter.
    assert 'role="group" aria-label="Show alerts sent by"' in alerts
    assert 'data-channel="slack"' in alerts
    assert 'return ev.channel === alertChannelFilter || ev.channel === "both";' in alerts
    assert "Every alert sent by email or Slack, and whether it was delivered." in alerts
    assert 'slack: "Every alert sent to Slack, and whether it was delivered.",' in alerts
    assert '(ev.channel === "slack" ? "Slack" : "—")' in alerts
    # The Slack view hides Recipient: every row there would say "Slack".
    assert 'classList.toggle("hide-recipient", alertChannelFilter === "slack");' in alerts
    # The button matches the page heading (Alert Configuration) and its
    # notice ("Saved Configuration.").
    assert '<button type="submit" class="text-button">Save Configuration</button>' in alerts
    # Only decoys with their own recipient are named (3 at most); the rest
    # are described, so the line stays short with many decoys.
    assert 'var defaultLabel = anyOwn ? "every decoy without its own recipient" : "every decoy";' in alerts
    assert 'names.slice(0, 3).join(", ") + " and " + (names.length - 3) + " more"' in alerts
    assert "usingDefault" not in alerts

    # A decoy's override is just its two optional fields.
    personas = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    assert "Alerts for this decoy (optional)" in personas
    assert '"This decoy\'s email (optional)"' in personas
    assert '"This decoy\'s Slack webhook (optional)"' in personas
    assert 'alert_routing_level: routingFromFields(fv("contact_email").trim(), fv("slack_webhook").trim()),' in personas
    assert 'name="alert_routing_level"' not in personas
    assert "Use the Alerts page setting" in personas


def test_which_alerts_are_sent_card_sits_above_both_channels():
    """Minimum risk level and excluded IPs apply to email and Slack, so they
    get their own card above Email instead of sitting under Slack."""
    alerts = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")
    card = alerts.index('<h2 class="alerts-channel-title">Which alerts are sent</h2>')
    assert card < alerts.index('id="globalMinRiskLevel"') < alerts.index('id="excludedIps"')
    assert alerts.index('id="excludedIps"') < alerts.index('<h2 class="alerts-channel-title">Email</h2>')
    assert "Applies to email and Slack. A decoy can set its own on the Personas page." in alerts


def test_per_decoy_alerts_start_folded_unless_the_decoy_has_its_own():
    personas = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    # Edit form: opens by itself when the decoy has its own setting.
    assert "'<details class=\"config-fold\"' + (hasOwnAlertSettings(config) ? ' open' : '') + '>'" in personas
    assert 'return Boolean(ownRecipient(config, "email") || ownRecipient(config, "slack") || config.alert_min_risk_level);' in personas
    # Create form: always starts closed.
    assert "+ '<details class=\"config-fold\">'" in personas
    assert personas.count('<summary class="config-fold-summary"><h3 class="config-section-title">Alerts for this decoy (optional)</h3></summary>') == 2
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".config-fold-summary::-webkit-details-marker" in css


def test_decoy_popup_keeps_its_own_scroll_position():
    """The popup body is reused between decoys. Each decoy reopens where it
    was left (or at the top), never where another decoy was scrolled to;
    Create always starts at the top."""
    personas = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    # Saved on close, read before the popup is hidden, never for Create.
    close_body = personas.split("function closeModal() {", 1)[1].split("\n    }\n", 1)[0]
    save = "modalScrollByPersona[expandedPersonaId] = modalContainer.scrollTop;"
    assert save in close_body
    assert "expandedPersonaId !== _CREATE_SENTINEL" in close_body
    assert close_body.index(save) < close_body.index("modalBackdrop.hidden = true;")
    # Restored only once the popup is visible: edit form, then create form.
    edit_open, create_open = personas.split("modalBackdrop.hidden = false;")[1:3]
    assert "modalContainer.scrollTop = modalScrollByPersona[personaId] || 0;" in edit_open.split("}", 1)[0]
    assert "modalContainer.scrollTop = 0;" in create_open.split("}", 1)[0]


def test_alerts_form_labels_say_which_fields_are_optional():
    """Neither login field is required: some mail servers need no login.
    The form doesn't second-guess combinations; the test email reports
    what's wrong."""
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert "Username (if your mail server needs a login)" in html
    assert "Password (for Gmail, an app password)" in html
    assert "smtpLoginProblem" not in html
    assert "pwLoginHint" not in html


def test_alerts_password_state_is_short_and_says_when_it_changed():
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert 'pwEl.textContent = configured ? "✓ Password saved" : "";' in html
    assert '? "Leave blank to keep the saved password"' in html
    assert "No app password saved." not in html
    assert 'if (payload.smtp_password) savedMessage += " New password saved.";' in html
    # A saved password can be removed: an explicit "" (null keeps it).
    assert 'class="text-button secret-remove" id="removePasswordBtn" hidden>Remove</button>' in html
    # It asks first, in the same dialog style as Log Out.
    assert 'id="removePasswordModal" class="modal-backdrop" hidden aria-modal="true" role="dialog"' in html
    assert "Remove the saved password? Email alerts won't be sent until you add one." in html
    assert 'removePasswordBtn.addEventListener("click", openRemovePasswordConfirm);' in html
    assert "event.target === removePasswordModal" in html
    # A mouse click leaves no focus highlight; keyboard use still shows it.
    assert "removeOpenedByKeyboard = Boolean(event && event.detail === 0);" in html
    assert "if (removeOpenedByKeyboard && !removePasswordBtn.hidden) removePasswordBtn.focus();" in html
    assert 'document.getElementById("removePasswordBtn").hidden = !configured;' in html
    assert 'payload.smtp_password = "";' in html
    assert 'await saveAlertConfig(payload, "Password removed.");' in html


def test_saving_shows_one_message_not_a_second_inline_one():
    """The notice reports the save; an inline "Saving…" next to the button
    only repeated it."""
    for page in ("alerts.html", "personas.html"):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert 'textContent = "Saving…"' not in html, page


def test_failed_requests_never_show_a_bare_status_code():
    """Users get the server's own message or a plain sentence that helps
    them act, never "HTTP 503" or "Request failed (500)"."""
    for page in (
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert "function requestFailedMessage(status)" in html, page
        assert "Request failed for ${url}" not in html, page
        assert 'extractErrorDetail(e, "HTTP "' not in html, page
        assert 'extractErrorDetail(err, "HTTP "' not in html, page

    # Personas Analytics once showed "Couldn't load analytics: analytics 503"
    # because these helpers threw the status instead of the server's message.
    personas = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    for bare in ('"/personas " + r.status', '"/persona-configs " + r.status', '"analytics " + r.status'):
        assert bare not in personas, bare
    assert personas.count("if (!r.ok) throw new Error(await responseErrorMessage(r));") == 3
    assert "Is the database configured?" not in personas
    assert "Couldn\\'t load personas: ' + escHtml(requestErrorMessage(err))" in personas

    # The blocklist export and Log Out show Echidra's own message when it
    # answered, not a fixed "Try again" / "Check that Echidra is running".
    analytics = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")
    assert "Request failed (${response.status})" not in analytics
    assert '"Couldn\'t load the blocklist. Try again."' not in analytics
    assert "showNotice(`Couldn't load the blocklist: ${error instanceof TypeError" in analytics
    for page in (
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert "HTTP ${response.status}" not in html, page
        assert '"HTTP " + r' not in html, page
        assert "failure.fromServer = true;" in html, page
        assert ".fromServer ? " in html, page


def test_server_error_text_matches_the_dashboard_fallback():
    """A 500 used to send "Internal server error", which every page showed
    as is, so the page's own helpful fallback never appeared."""
    from classifier.api.app import SERVER_ERROR_DETAIL

    for page in (
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert f'return "{SERVER_ERROR_DETAIL}";' in html, page
    app_source = (DASHBOARD_PUBLIC_PATH.parents[1] / "classifier/api/app.py").read_text(encoding="utf-8")
    assert '"Internal server error"' not in app_source


def test_persona_and_finding_changes_confirm_what_happened():
    personas = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    assert '"Created persona " + targetId + "." : "Saved Persona."' in personas
    assert 'showNotice("Deleted persona " + personaId + ".", { success: true });' in personas
    assert "Can't reach Echidra. Check your connection or SSH tunnel" in personas

    intelligence = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    assert '"Marked as closed." : "Marked as open."' in intelligence
    assert 'showNotice("Couldn\'t update the finding: " + requestErrorMessage(error), { error: true });' in intelligence


def test_logout_dialog_leaves_no_focus_highlight_after_a_mouse_click():
    for page in (
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ):
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert "logoutOpenedByKeyboard = Boolean(event && event.detail === 0);" in html, page
        assert "if (logoutOpenedByKeyboard) logoutButton.focus();" in html, page
        assert 'aria-labelledby="logoutConfirmTitle">\n      <div class="modal" tabindex="-1"' in html, page


def test_every_password_field_has_a_show_hide_toggle():
    """Every password input across the dashboard (login, signup, confirm,
    SMTP) must let the user reveal what they typed before submitting --
    a password field with no way to check for typos is a common source of
    lockouts and misconfigured SMTP credentials."""
    fields_by_page = {
        "auth.html": ["loginPassword", "signupPassword", "confirmPassword"],
        "alerts.html": ["smtpPassword"],
    }
    for page, field_ids in fields_by_page.items():
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")

        assert "password-field-wrapper" in html, page
        assert "initPasswordToggle" in html, page
        for field_id in field_ids:
            assert f'id="{field_id}"' in html, (page, field_id)
            assert f'id="{field_id}Toggle"' in html, (page, field_id)
            assert f'initPasswordToggle("{field_id}", "{field_id}Toggle")' in html, (
                page,
                field_id,
            )


def test_no_dashboard_page_shows_a_full_page_loader():
    """A full-viewport loading overlay hides the header/nav along with the
    content -- every page's loading state must live inside its own table or
    list container instead, never block the whole page."""
    pages = [
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ]
    for page in pages:
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert 'id="pageLoader"' not in html, page
        assert "hidePageLoader" not in html, page

    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert "position: fixed;\n  inset: 0;\n  z-index: 4000;" not in css


def test_high_volume_tables_show_a_loader_inside_their_own_container():
    """Pages whose table can hold a lot of rows -- sessions (up to 500) and
    the alert history (up to 200) -- show a loading row unconditionally and
    immediately; a colspan-wide spinner row so it disappears the instant
    real rows replace it, not on a separate timer. personas.html and
    index.html don't fetch into a table at all, so they never show one."""
    table_pages = {
        "sessions.html": 'tableBody.innerHTML = \'<tr><td colspan="8" class="table-loader-cell"><div class="spinner" role="status" aria-label="Loading sessions"></div></td></tr>\';',
        "alerts.html": 'tbody.innerHTML = \'<tr><td colspan="8" class="table-loader-cell"><div class="spinner" role="status" aria-label="Loading alert history"></div></td></tr>\';',
    }
    for page, loader_line in table_pages.items():
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert loader_line in html, page

    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".table-loader-cell {" in css


def test_every_data_container_shows_a_spinner_on_first_paint():
    """After login or a page change, each table/panel shows a spinner in its
    own box until its first fetch replaces it, instead of sitting blank."""
    initial_loaders = {
        "sessions.html": '<tbody id="sessionsTableBody"><tr><td colspan="8" class="table-loader-cell">',
        "intelligence.html": '<tbody id="issueTableBody"><tr><td colspan="6" class="table-loader-cell">',
        "personas.html": '<tbody id="personaTableBody"><tr><td colspan="5" class="table-loader-cell">',
        "alerts.html": '<tbody id="alertEventsBody"><tr><td colspan="8" class="table-loader-cell">',
        "analytics.html": '<div id="analyticsLoading" class="panel-loader">',
    }
    for page, marker in initial_loaders.items():
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert marker in html, page

    index_html = (DASHBOARD_PUBLIC_PATH / "index.html").read_text(encoding="utf-8")
    assert '<div id="mapLoader" class="panel-loader map-loader">' in index_html
    assert 'aria-label="Loading recent events"' in index_html
    assert 'document.getElementById("mapLoader").hidden = true;' in index_html


def _setTimeout_delays(html: str, marker: str) -> list[int]:
    """Return the millisecond delay argument of every setTimeout(...) call
    whose preceding text contains marker -- so a test can assert the actual
    configured delay instead of just that a setTimeout(...) call exists
    somewhere (which would still pass if the delay were changed to 0, 30000,
    or anything else)."""
    delays = []
    for match in re.finditer(r"setTimeout\([^,]*,\s*(\d+)\s*\)", html):
        window_start = max(0, match.start() - 400)
        if marker in html[window_start:match.start()]:
            delays.append(int(match.group(1)))
    return delays


def test_slow_loads_get_a_delayed_loader_not_an_immediate_one():
    """Issue lookups (Intelligence), persona analytics, and the Analytics
    charts are all normally fast -- unlike Sessions/Alerts' immediate
    loader, these only show a spinner if that particular fetch is actually
    still running after 300ms, so a fast response never flashes one."""
    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    assert '<tr><td colspan="6" class="table-loader-cell"><div class="spinner" role="status" aria-label="Loading issues"></div></td></tr>' in intelligence_html
    # Background refresh ticks must never trigger the delayed loader --
    # rebuilding the table under an analyst mid-read is exactly what the
    # background guard right after this exists to prevent.
    assert "const loadingTimer = background ? null : setTimeout(" in intelligence_html
    assert _setTimeout_delays(intelligence_html, "loadingTimer") == [300]

    personas_html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    # Visible on first paint until the persona list and first analytics
    # arrive; later persona or range changes use the delay.
    assert '<div id="analyticsLoading" class="panel-loader">' in personas_html
    assert '<div id="analyticsPlaceholder" class="analytics-placeholder" hidden>' in personas_html
    assert _setTimeout_delays(personas_html, "loadingTimer") == [300]
    # Request-scoped, not just "does the dropdown still say this persona" --
    # re-selecting the same persona (or a quick back-and-forth landing on it
    # again) would otherwise let an older, slower fetch for that identical
    # persona overwrite a newer one's result.
    assert "var personaAnalyticsRequestId = 0;" in personas_html
    assert "if (requestId === personaAnalyticsRequestId) loading.hidden = false;" in personas_html
    assert "if (requestId !== personaAnalyticsRequestId) return;" in personas_html

    analytics_html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")
    # Visible on first paint (first load); later range changes use the delay.
    assert 'id="analyticsLoading" class="panel-loader">' in analytics_html
    assert "const loadingTimer = background ? null : setTimeout(" in analytics_html
    assert _setTimeout_delays(analytics_html, "loadingTimer") == [300]
    assert "setInterval(() => applyRange({ background: true }), 30000);" in analytics_html
    # Same request-scoping as personas.html, so a superseded request (eg.
    # the background tick racing a user's Apply click) can't hide the
    # loader or render stale data over a newer, still-in-flight request.
    assert "let analyticsRequestId = 0;" in analytics_html
    assert "if (requestId === analyticsRequestId) loadingEl.hidden = false;" in analytics_html
    assert "if (requestId !== analyticsRequestId) return;" in analytics_html

    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".panel-loader {" in css
    assert ".panel-loader[hidden] {" in css


def test_hidden_detail_blocks_stay_hidden():
    # The Session Inspector's "Intelligence Findings" block starts hidden and
    # is shown only when the session is part of a finding; .detail-block's own
    # display:grid must not override that.
    sessions_html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")
    assert 'class="detail-block" aria-label="Intelligence findings" id="sessionFindings" hidden' in sessions_html

    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    hidden_rule = css.split(".detail-block[hidden] {", 1)[1].split("}", 1)[0]
    assert "display: none;" in hidden_rule


def test_issue_evidence_samples_are_not_called_commands():
    # The "Matched:" samples in an issue's evidence are classifier evidence
    # sentences, not commands, so the heading must not call them commands.
    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    assert "<h3>What was seen</h3>" in intelligence_html
    assert "Matched Commands" not in intelligence_html


def test_issue_detail_opens_with_a_summary_header():
    # The Issue Detail panel starts with the finding's name, severity,
    # status, session count and techniques, before the evidence.
    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    body = intelligence_html.split("issueInspectorBody.innerHTML = `", 1)[1].split("`;\n", 1)[0]
    summary = body.split('<section class="issue-summary"', 1)[1]
    assert body.index('class="issue-summary"') < body.index("renderEvidence(issue.evidence, issue.source_ips)")
    for piece in ("issue-summary-title", "risk-badge", "status-toggle", "issue-summary-count", "mitre-technique-list"):
        assert piece in summary
    # Techniques share the severity/status row, and the count names its range.
    meta = summary.split('class="issue-summary-meta"', 1)[1].split("</div>", 1)[0]
    assert "mitre-technique-list" in meta
    assert "selectedRangePhrase()" in meta
    # Facts first, the action last: severity, technique, then the status toggle.
    assert meta.index("risk-badge") < meta.index("mitre-technique-list") < meta.index("status-toggle")
    # Technique chips and source addresses sit on the darkest background so
    # they stand out from the panel.
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    chip = css.split(".issue-summary-meta .mitre-technique-list li {", 1)[1].split("}", 1)[0]
    assert "background: var(--bg);" in chip
    address = css.split(".issue-source-list code {", 1)[1].split("}", 1)[0]
    assert "background: var(--bg);" in address


def test_issue_evidence_times_match_the_sessions_page_format():
    # The evidence sentence's UTC times are shown in local time in the same
    # dd/mm/yy hh:mm AM/PM format as the Sessions page.
    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    sessions_html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")
    assert "formatEvidenceTimes(formatEvidenceCounts(summary))" in intelligence_html
    format_body = lambda html, name: html.split(f"function {name}(date) {{", 1)[1].split("\n    }\n", 1)[0]
    assert format_body(intelligence_html, "formatLocalTime") == format_body(sessions_html, "formatSessionTime")
    from classifier.storage import issue_sync
    source = Path(issue_sync.__file__).read_text(encoding="utf-8")
    assert '"%Y-%m-%d %H:%M UTC"' in source


def test_issue_detail_status_is_a_working_toggle():
    # The panel's status is a real button wired to the table's handler, and a
    # change updates every toggle for that finding (row and panel together).
    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    body = intelligence_html.split("issueInspectorBody.innerHTML = `", 1)[1].split("`;\n", 1)[0]
    assert '<button\n              type="button"\n              class="status-toggle' in body
    assert 'data-issue-id="${escAttr(issue.id)}"' in body
    assert "status-chip" not in intelligence_html
    listener = intelligence_html.split('issueInspectorBody.addEventListener("click"', 1)[1].split("});", 1)[0]
    assert "handleStatusToggle(statusButton)" in listener
    handler = intelligence_html.split("async function handleStatusToggle(button) {", 1)[1].split("\n    }\n", 1)[0]
    assert 'querySelectorAll(".status-toggle[data-issue-id]")' in handler
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".status-chip" not in css


def test_issue_detail_evidence_names_its_scope_and_source_addresses():
    # Evidence counts are all-time (the header follows the filter), and the
    # panel lists the addresses to block; the text people act on is full
    # colour, not muted.
    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    assert '<h3>Evidence <span class="detail-block-scope">(all time)</span></h3>' in intelligence_html
    assert "renderEvidence(issue.evidence, issue.source_ips)" in intelligence_html
    assert "const SOURCE_IP_LIMIT = 5;" in intelligence_html
    from classifier.storage.repository import ISSUE_SOURCE_IP_LIMIT
    assert ISSUE_SOURCE_IP_LIMIT == 5
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    panel_text = css.split("#issueInspectorBody .detail-block p {", 1)[1].split("}", 1)[0]
    assert "color: var(--text);" in panel_text


def test_issue_evidence_samples_are_a_short_plain_list_with_readable_counts():
    # "What was seen" items are sentences: a plain bulleted list of at most
    # 3, not monospace code boxes; evidence counts get thousands separators.
    intelligence_html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")
    assert "const EVIDENCE_SAMPLE_LIMIT = 3;" in intelligence_html
    assert ".slice(0, EVIDENCE_SAMPLE_LIMIT)" in intelligence_html
    assert "formatEvidenceCounts(summary)" in intelligence_html
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    samples_rule = css.split(".evidence-samples li {", 1)[1].split("}", 1)[0]
    assert "monospace" not in samples_rule
    assert "border:" not in samples_rule


def test_modal_backdrop_dims_without_blur_so_modal_scrolling_stays_smooth():
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    backdrop = css.split(".modal-backdrop {", 1)[1].split("}", 1)[0]

    assert "background: rgba(0, 0, 0, 0.82);" in backdrop
    assert "backdrop-filter:" not in backdrop.replace("No backdrop-filter", "")


def test_every_dashboard_page_styles_the_logout_modal_close_button_as_danger():
    pages = [
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ]
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".modal-close-danger {" in css

    for page in pages:
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert 'class="modal-close modal-close-danger" id="logoutConfirmCloseBtn"' in html, page


def test_failed_logout_restores_focus_to_the_logout_button():
    """logoutButton.disabled = true (set before the fetch) drops keyboard
    focus even though closeLogoutConfirm() had just set it there -- on a
    failed logout the button is re-enabled but focus was never restored,
    stranding a keyboard user's focus nowhere after the alert() closes."""
    pages = [
        "index.html",
        "sessions.html",
        "analytics.html",
        "intelligence.html",
        "personas.html",
        "alerts.html",
    ]
    for page in pages:
        html = (DASHBOARD_PUBLIC_PATH / page).read_text(encoding="utf-8")
        assert 'logoutButton.disabled = false;\n        logoutButton.textContent = "Log Out";\n        logoutButton.focus();' in html, page
        # While the request runs the button says so, and a second click does nothing.
        assert 'logoutButton.disabled = true;\n      logoutButton.textContent = "Logging out…";' in html, page


def test_cross_buttons_have_no_fill_behind_the_x():
    """Every close (x) button -- the default modal-close and the danger
    logout variant -- shows only a border and the x mark, no solid fill
    behind it."""
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert "background: transparent;\n  color: var(--muted);" in css
    assert "border-color: #e5484d;\n  background: transparent;\n  color: #e5484d;" in css


def test_standard_buttons_use_the_dark_scheme_with_a_raised_shadow():
    """text-button/logout-button use the original dark surface color scheme
    (not the white-bg/black-text variant), lifted off the page with a
    shadow so they read as raised/tactile."""
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert "color: var(--text);\n  background: var(--surface-hover);\n  cursor: pointer;" in css
    assert "box-shadow: 0 2px 4px rgba(0, 0, 0, 0.45)" in css
    assert ".text-button:active {" in css

    # .logout-button is a separate, non-combined rule (not comma-joined with
    # .text-button) that happens to currently match it -- assert on it by
    # name too, or a future regression/divergence there would pass silently.
    assert ".logout-button {" in css
    assert "color: var(--text);\n  background: var(--surface-hover);\n  cursor: pointer;\n  font-size: 14px;\n  font-weight: 500;\n  box-shadow: 0 2px 4px rgba(0, 0, 0, 0.45)" in css
    assert ".logout-button:active {" in css


def test_sessions_table_has_pagination_controls():
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")

    assert 'id="sessionsPagination" class="table-pagination"' in html
    assert "function renderPagination(totalPages)" in html
    assert "SESSIONS_PAGE_SIZE = 10" in html

    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    assert ".table-pagination {" in css
    assert "justify-content: flex-end;" in css


def test_pagination_render_restores_focus_after_destroying_the_clicked_button():
    """renderPagination() replaces its own innerHTML on every Prev/Next
    click, destroying the button that had focus -- without restoring it
    somewhere, a keyboard user's focus is lost to <body>. Only do this when
    focus was actually inside the pagination area (a Prev/Next click), not
    on an unrelated re-render like the initial load or a new date range."""
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")

    assert "const hadFocusInside = paginationContainer.contains(document.activeElement);" in html
    assert 'id="sessionsPaginationStatus" tabindex="-1"' in html
    assert (
        "if (hadFocusInside) {\n"
        '        document.getElementById("sessionsPaginationStatus").focus();\n'
        "      }"
    ) in html


def test_disabled_pagination_button_does_not_pick_up_hover_styling():
    """:disabled doesn't stop :hover from matching in CSS -- without an
    explicit reset, mousing over a disabled Prev/Next button still shows
    the enabled-button hover border/background, a false affordance for a
    button that does nothing when clicked."""
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    # The date range button shares the reset: Persona analytics disables it
    # when there are no personas.
    assert (
        ".table-pagination .text-button:disabled:hover,\n"
        ".table-pagination .text-button:disabled:focus-visible,\n"
        ".time-range-control .text-button:disabled:hover,\n"
        ".time-range-control .text-button:disabled:focus-visible {\n"
        "  border-color: var(--line);\n"
        "  background: var(--surface-hover);\n"
        "}"
    ) in css

    # Every modal close button (logout, persona config) uses the same red
    # danger styling for visual consistency.
    personas_html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    assert 'class="modal-close modal-close-danger" id="modalCloseBtn"' in personas_html


def test_sessions_table_persona_column_shows_only_the_friendly_name():
    """The Persona column previously also showed the raw session_id
    underneath the friendly name -- just the name now, keeping the cell
    focused on what it's labeled as. session.sessionId itself is still used
    elsewhere (expanding a row's detail view fetches /sessions/{id}/events),
    so only the removed table-cell markup is asserted gone, not the field."""
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")

    assert "<strong>${escHtml(session.persona)}</strong>" in html
    assert "<span>Session ${escHtml(session.sessionId)}</span>" not in html
    assert "loadSessionEvents(session.sessionId)" in html


def test_personas_page_reopens_the_last_persona_and_tab():
    """The sidebar link is plain /personas, so coming back from another page
    used to open Configuration on the first persona. The last persona and tab
    are kept in localStorage and used only when the URL names neither, and
    every storage call is guarded so a blocked store can't break the page."""
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")

    assert (
        'var restoreLastView = !new URLSearchParams(window.location.search).has("persona")'
        " && !window.location.hash;"
    ) in html
    assert "try { return window.localStorage.getItem(key); } catch (e) { return null; }" in html
    assert "saveLastView(LAST_TAB_KEY, tab);" in html
    assert "saveLastView(LAST_PERSONA_KEY, personaId);" in html

    # A persona the URL or last visit names loads alongside the persona list,
    # not after it, and isn't fetched a second time once the list arrives.
    assert "if (prefetchedPersona) loadPersonaAnalytics(prefetchedPersona);" in html
    assert "if (initial && initial === prefetchedPersona) {" in html
    assert html.index("prefetchedPersona = knownPersona;") < html.index(
        "var results = await Promise.all([fetchPresets(), fetchConfigs()]);"
    )
    assert '(restoreLastView && readLastView(LAST_TAB_KEY) === "analytics")' in html
    assert "|| (restoreLastView ? readLastView(LAST_PERSONA_KEY) : null);" in html

    # The tab is chosen in its own script ahead of the main one, so the page
    # never draws Configuration first and then switches. The dropdown code
    # loads in the head, so the persona dropdown is styled and shows the
    # known persona (not the raw "Select a persona…" select) from the start.
    assert html.index('<script src="/custom-select.js"></script>') < html.index("</head>")
    assert html.index("function showTab(tab)") < html.index("function showNotice(message, options)")
    assert (
        'document.getElementById("personaSelector").options[0].textContent = knownPersona || "Loading personas…";'
    ) in html
    assert html.index("initCustomSelects(analyticsView);") < html.index("function showNotice(message, options)")
    assert "sel.options[0].textContent = PERSONA_PLACEHOLDER_TEXT;" in html
    assert "prefetchedPersona = knownPersona;" in html
    # If the persona list fails, the first-load spinner gives way to a note.
    assert '"Couldn\'t load personas. Reload the page to try again."' in html


def test_persona_peak_hours_fits_its_card_without_a_scrollbar():
    """Peak Attack Hours used to sit in an always-scrolling box, which showed
    an empty scrollbar when nothing overflowed. With all 24 hours sent by the
    server it fits the card, labelled every 3rd hour."""
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert "scrollable" not in html
    assert "line-chart-scroll" not in css
    assert '<div class="bar-chart" id="hoursChart"' in html


def test_persona_peak_hours_is_a_full_width_bar_chart_like_analytics():
    """Peak Attack Hours matches Analytics' Attacks by Hour: bars on a scale,
    a stub for empty hours, the whole column as the hover target, every 3rd
    hour labelled. The two time charts span the row so 24 columns fit with
    their counts on top. Chart tooltips are 13px."""
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert 'renderBarChart("hoursChart", (data.peak_hours || []).map(function(d) {' in html
    assert 'tip: formatHourRange(d.hour) + ": " + formatSessionCount(d.count)' in html
    assert "}), 8);" in html
    assert "'<div class=\"stacked-bar is-empty\" style=\"height: 2px;\"></div>'" in html
    assert "return '<div class=\"bar-column\" data-tip=\"' + tip + '\" aria-label=\"' + tip + '\">'" in html
    assert html.count('<div class="chart-card chart-card-wide">') == 2
    assert ".persona-analytics-body .chart-card-wide {\n  grid-column: 1 / -1;\n}" in css

    assert "padding: 8px 11px;" in css
    assert "color: var(--text);\n  font-size: 13px;\n  line-height: 1.4;\n  pointer-events: none;" in css


def test_persona_sessions_trend_labels_the_first_and_last_day():
    """The trend axis labelled every Nth day from the first, so the range's
    last day (eg. today) often had no label. The bar chart always labels the
    last column and drops a regular label too close before it."""
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")

    assert "return i === lastIndex || (i % labelStep === 0 && (i === 0 || lastIndex - i >= labelStep / 2));" in html


def test_chart_hover_cursor_column_highlight_and_risk_tooltip():
    """Line-chart dots aren't clickable, so they keep the arrow cursor. A
    Risk Trend column is hovered as a whole, with a faint fill, and its
    tooltip lists each risk level with its colour, then the total."""
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")

    # The line charts (and their dots) are gone: every time chart is bars.
    assert ".line-chart" not in css
    assert ".bar-column:hover {\n  background: rgba(255, 255, 255, 0.04);\n}" in css
    assert ".chart-tip-swatch {" in css
    assert ".chart-tip-total {" in css

    assert 'data-risk-high="${point.high}" data-risk-medium="${point.medium}" data-risk-low="${point.low}"' in html
    assert 'row("chart-tip-row chart-tip-total", "Total", total)' in html
    # Built with textContent, never innerHTML, so a label can't inject markup.
    assert "title.textContent = target.dataset.tipTitle;" in html


def test_analytics_charts_use_the_12_hour_clock_and_dates_with_the_year():
    """Attacks by Hour used 24-hour labels (00-23, "08:00 – 09:00") while the
    rest of the dashboard is 12-hour. It now uses the hour picker's labels,
    every 3rd hour on the axis, and says "1 session". Risk Trend tooltips
    give the year; the axis stays short."""
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")

    assert "return `${HOUR_OPTIONS[hour].label} – ${HOUR_OPTIONS[(hour + 1) % 24].label}`;" in html
    assert ":00 – " not in html
    assert "label: HOUR_OPTIONS[Number(hour)].label," in html
    assert "tip: `${formatHourRange(hour)}: ${formatSessionCount(count)}`" in html
    assert 'return `${count} ${count === 1 ? "session" : "sessions"}`;' in html
    assert "${values[i]} sessions" not in html

    assert "tipLabel: formatTrendLabel(point.date, bucket, true)" in html
    assert '...(withYear ? { year: "numeric" } : {})' in html
    assert 'data-tip-title="${escHtml(point.tipLabel)}"' in html


def test_risk_trend_thins_column_labels_and_reads_clearly():
    """With up to 31 daily columns there isn't room for every date, so
    every Nth column is labelled, always the last, and unlabelled columns
    keep the space so bars stay level. Counts are white 13px and dates 12px
    in the lighter grey, on one line."""
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert "const labelStep = Math.max(1, Math.ceil(points.length / maxLabels));" in html
    assert "}), 12);" in html  # Risk Trend: about 12 date labels
    assert '<span class="bar-label${showLabel(i) ? "" : " is-unlabelled"}">' in html

    assert ".bar-value {\n  display: block;\n  min-height: 18px;\n  color: var(--text);\n  text-align: center;\n  font-size: 13px;" in css
    assert ".bar-label {\n  justify-self: center;\n  white-space: nowrap;\n  color: var(--hint);\n  text-align: center;\n  font-size: 13px;" in css
    assert ".bar-label.is-unlabelled {\n  visibility: hidden;\n}" in css
    # The legend sits clear of the date labels (Risk Trend only).
    assert ".bar-chart + .map-legend {\n  margin-top: 30px;\n}" in css
    # Empty columns show no "0"; the count line keeps its height.
    assert '<span class="bar-value">${total ? total.toLocaleString("en-US") : ""}</span>' in html
    assert ".bar-value {\n  display: block;\n  min-height: 18px;" in css
    assert 'id="riskTrendChart" class="bar-chart"' in html


def test_alerts_history_refresh_keeps_scroll_and_page():
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert "setInterval(function () { loadAlertEvents({ background: true }); }, 30000);" in html
    assert "setInterval(loadAlertEvents, 30000);" not in html
    # Only the first load swaps the table for the spinner.
    assert "if (!background) {\n        tbody.innerHTML = '<tr><td colspan=\"8\" class=\"table-loader-cell\">" in html
    assert "applyAlertChannelFilter({ keepPage: background });" in html
    assert "if (!(options && options.keepPage)) currentAlertsPage = 1;" in html
    assert "if (background) return;" in html
    assert 'getElementById("alertsPaginationStatus").focus({ preventScroll: true });' in html
    assert 'getElementById("historyTitle").focus({ preventScroll: true });' in html


def test_persona_technical_fields_have_no_spellcheck():
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")

    # Every formInput except Display Name ("name") gets spellcheck="false".
    assert 'var SPELLCHECKED_INPUTS = ["name"];' in html
    assert "SPELLCHECKED_INPUTS.indexOf(name) === -1 ? ' spellcheck=\"false\"' : \"\";" in html
    assert '(required ? " required" : "") + spellcheck + \' />\'' in html
    # Textareas and decoy boxes: both the Edit and the Create window.
    assert html.count('name="fake_users" rows="3" spellcheck="false"') == 2
    assert html.count('name="running_processes" rows="3" spellcheck="false"') == 2
    assert 'name="decoy_path" placeholder="/var/www/html/config.php" value="\' + escAttr(path) + \'" spellcheck="false" />' in html
    assert 'name="decoy_content" rows="2" placeholder="file content…" spellcheck="false">' in html
    assert 'placeholder="e.g. ubuntu_web_server" spellcheck="false" />' in html
    # Internal Notes is written in words, so it keeps spell-check.
    assert 'name="internal_notes" rows="2" spellcheck' not in html


def test_alert_history_stops_waiting_after_10_seconds():
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert "var ALERT_HISTORY_TIMEOUT_MS = 10000;" in html
    assert "var loaded = await withTimeout(fetchAlertHistory(), ALERT_HISTORY_TIMEOUT_MS);" in html
    assert (
        '<tr><td colspan="8" class="empty-state">The alert history took too long to load. '
        "Reload the page to try again.</td></tr>"
    ) in html
    # Every history row spans all 8 columns.
    assert 'colspan="7"' not in html


def test_alert_history_cards_use_server_counts_with_separators():
    html = (DASHBOARD_PUBLIC_PATH / "alerts.html").read_text(encoding="utf-8")

    assert "renderSummary(alertSummary && alertSummary[alertChannelFilter]);" in html
    assert 'metricSuccess: "delivered",' in html
    assert 'metricLast24h: "last_24h",' in html
    assert 'Number.isFinite(value) ? value.toLocaleString("en-US") : "N/A"' in html
    # The cards are no longer counted from the capped history list.
    assert "events.filter(function(e) { return e.success; })" not in html
    assert "allAlertEventsTotal" not in html


def test_session_inspector_timeline_uses_a_loader_and_notes_not_command_rows():
    html = (DASHBOARD_PUBLIC_PATH / "sessions.html").read_text(encoding="utf-8")
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert '<div class="timeline-loader"><div class="spinner" role="status" aria-label="Loading commands"></div></div>' in html
    assert "<li>Loading…</li>" not in html
    # Status messages are notes, never items in the command list.
    for message in (
        "No commands were captured in this session.",
        "The command timeline took too long to load. Close and reopen this session to retry.",
        "Could not load the command timeline. Close and reopen this session to retry.",
    ):
        assert f'<p class="inspector-note">{message}</p>' in html
        assert f"<li>{message}</li>" not in html
    assert "const COMMAND_TIMELINE_TIMEOUT_MS = 10000;" in html
    assert "withTimeout(fetchJSON(`/sessions/${sessionId}/events`), COMMAND_TIMELINE_TIMEOUT_MS)" in html
    assert ".timeline-loader {\n  padding: 12px 0;\n}" in css


def test_issues_table_session_count_uses_thousands_separators():
    html = (DASHBOARD_PUBLIC_PATH / "intelligence.html").read_text(encoding="utf-8")

    assert '<td>${escHtml((Number(issue.session_count) || 0).toLocaleString("en-US"))}</td>' in html
    assert "<td>${escHtml(issue.session_count)}</td>" not in html


def test_persona_and_site_analytics_counts_use_thousands_separators():
    personas = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    analytics = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")

    # Personas Analytics tab: the three cards and both ranked lists.
    assert 'getElementById("metricSessions").textContent = (Number(data.sessions_captured) || 0).toLocaleString("en-US");' in personas
    assert 'getElementById("metricHighRisk").textContent = highRisk.toLocaleString("en-US");' in personas
    assert 'getElementById("metricTechniques").textContent = (data.top_techniques || []).length.toLocaleString("en-US");' in personas
    assert "'</span><span>' + (Number(e[1]) || 0).toLocaleString(\"en-US\") + '</span></div>'" in personas
    assert "+ '<span>' + (Number(t.count) || 0).toLocaleString(\"en-US\") + '</span>'" in personas
    assert "'</span><span>' + e[1] + '</span></div>'" not in personas
    assert "+ '<span>' + t.count + '</span>'" not in personas

    # Analytics page: intent cards, ranked lists and the coverage line.
    assert 'getElementById(elementId).textContent = (Number(intentCounts[intent]) || 0).toLocaleString("en-US");' in analytics
    assert '<span>${(Number(value) || 0).toLocaleString("en-US")}</span>' in analytics
    assert '<span>${value}</span>' not in analytics
    assert 'Classified: ${classified.toLocaleString("en-US")} of ${total.toLocaleString("en-US")} sessions' in analytics


def test_risk_trend_draws_bars_on_a_round_number_scale():
    """Risk Trend is drawn like Datadog's or Elastic's alert histogram:
    round numbers down the left, faint grid lines, a solid baseline that
    empty days sit on, and slim square bars, instead of wide rounded bars
    with no scale and an 8px minimum that made 1 and 5 look the same."""
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert "return Math.max(1, step);" in html
    assert "const top = Math.ceil(max / step) * step;" in html
    assert '<span class="risk-grid-line${tick === 0 ? " is-baseline" : ""}"' in html
    assert "${tick.toLocaleString(\"en-US\")}" in html
    assert 'style="height: ${total ? Math.max(2, heightOf(total)) : 2}px;"' in html
    # An empty day gets a grey stub on the baseline, so it reads as zero
    # rather than missing.
    assert '<div class="stacked-bar${total ? "" : " is-empty"}"' in html
    assert ".stacked-bar.is-empty {\n  background: var(--subtle);\n}" in css
    # Axis values (Risk Trend numbers and dates, line chart ticks) in the
    # lighter grey.
    assert "transform: translateY(50%);\n  color: var(--hint);" in css
    assert "color: var(--hint);\n  text-align: right;\n  font-size: 13px;" in css
    assert "Math.max(8, (total / max) * 170)" not in html

    assert "--risk-baseline: 24px;" in css
    assert ".risk-grid-line.is-baseline {\n  background: var(--border-strong);\n}" in css
    assert "width: min(48px, 50%);\n  border-radius: 2px 2px 0 0;" in css
    # The baseline offset counts on a fixed date-row height.
    assert "line-height: 16px;\n  height: 16px;" in css


def test_persona_charts_use_the_12_hour_clock_and_dates_with_the_month_name():
    """Personas matches Analytics: Peak Attack Hours in 12-hour form
    ("6 PM – 7 PM"), dates as "20 Oct" on the axis and "20 Oct 2026" in
    tooltips (dd/mm read as mm/dd for US users), and "1 session"."""
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")

    assert 'return (hour % 12 === 0 ? 12 : hour % 12) + " " + (hour < 12 ? "AM" : "PM");' in html
    assert 'return formatHour12(hour) + " – " + formatHour12((hour + 1) % 24);' in html
    assert "label: formatHour12(d.hour)," in html
    assert ':00 – ' not in html
    assert 'var options = { day: "2-digit", month: "short" };\n      if (withYear) options.year = "numeric";\n      return date.toLocaleDateString("en-GB", options);' in html
    assert "return formatDate(parseDateKey(dateStr), true);" in html
    assert 'return count + " " + (count === 1 ? "session" : "sessions");' in html
    assert 'values[i] + " sessions"' not in html


def test_each_page_remembers_its_own_range_for_the_tab():
    """The navbar links carry no range, so each page reset to its default
    whenever you came back to it. Sessions, Analytics and Personas each keep
    their own last applied range (one key per page, so changing one doesn't
    change the others) for the browser tab -- sessionStorage, not
    localStorage, so it can't come back stale in a new tab days later -- and
    use it when the URL names none. An Intelligence link with no range still
    means all time on Sessions."""
    pages = {
        page: (DASHBOARD_PUBLIC_PATH / f"{page}.html").read_text(encoding="utf-8")
        for page in ("sessions", "analytics", "personas")
    }

    for page, html in pages.items():
        assert f'SAVED_RANGE_KEY = "echidra.range.{page}";' in html, page
        assert "window.sessionStorage.getItem(SAVED_RANGE_KEY)" in html, page
        assert "window.sessionStorage.setItem(SAVED_RANGE_KEY, range.toString());" in html, page
        assert "localStorage.setItem(SAVED_RANGE_KEY" not in html, page
        assert '"echidra.range"' not in html, page

    for page in ("sessions", "analytics"):
        html = pages[page]
        assert "function readRangeFromUrl(params = new URLSearchParams(window.location.search)) {" in html, page
        assert "return stored ? readRangeFromUrl(new URLSearchParams(stored)) : null;" in html, page
        assert "    rememberRange(params);\n    }" in html, page

    assert "const urlRange = readRangeFromUrl() || (issueScope ? null : readSavedRange());" in pages["sessions"]
    assert "let issueAllTime = Boolean(issueScope) && !readRangeFromUrl();" in pages["sessions"]
    assert "const savedRange = readRangeFromUrl() || readSavedRange();" in pages["analytics"]
    assert "rememberRange(fromDateInput.value, toDateInput.value);" in pages["personas"]
    assert "var savedRange = readSavedRange();" in pages["personas"]


def test_attacks_by_hour_is_a_bar_chart_like_risk_trend():
    """Attacks by Hour was a line whose tooltip needed the pointer exactly on
    an 8px dot. It now uses Risk Trend's bar chart: values down the left,
    grid lines, a stub for empty hours, and the whole column as the hover
    target, in one orange band."""
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")

    assert 'id="attacksByHourChart" class="bar-chart"' in html
    assert 'renderHourBars("attacksByHourChart", attacksByHour);' in html
    assert 'segments: [["count-fill", count]],' in html
    assert "})), 8);" in html  # every 3rd hour labelled
    assert "function renderLineChart" not in html
    assert "line-chart-dot" not in html
    assert ".bar-segment.count-fill {\n  background: #f6691d;\n}" in css


def test_persona_sessions_is_a_bar_chart_by_day_week_or_month():
    """Personas → Sessions was a line whose tooltip needed the pointer on an
    8px dot, with 77 crowded dots on a long range. It's now Risk Trend's bar
    chart, a column per day up to 31 days, per week (Monday to Sunday) up to
    180, per month beyond, with the subtitle following; partial weeks are
    named by the days inside the range. No line chart is left."""
    html = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")

    assert '<div class="bar-chart" id="trendChart"' in html
    assert 'var unit = spanDays <= 31 ? "day" : spanDays <= 180 ? "week" : "month";' in html
    assert "monday.setDate(date.getDate() - ((date.getDay() + 6) % 7));" in html
    assert 'tipLabel = formatDate(b.start, b.start.getFullYear() !== b.end.getFullYear()) + " – " + formatDate(b.end, true);' in html
    assert 'week: "Sessions per week (Monday to Sunday).",' in html
    assert 'renderBarChart("trendChart", trend.points, 12);' in html
    assert "renderAnalytics(data, range);" in html
    assert "renderLineChart" not in html
    assert "line-chart" not in html


def test_chart_subtitles_say_what_one_column_or_point_is():
    """Each time chart's subtitle states its rollup (per day, per week,
    per month, by hour of day), as Datadog and Grafana do. Risk Trend's
    changes with the bucket the server picked, so its title stays plain."""
    analytics = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")
    personas = (DASHBOARD_PUBLIC_PATH / "personas.html").read_text(encoding="utf-8")
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert '<p id="riskTrendSubtitle">Sessions per day, by risk level.</p>' in analytics
    assert 'week: "Sessions per week (Monday to Sunday), by risk level.",' in analytics
    assert 'month: "Sessions per month, by risk level."' in analytics
    assert "Risk Trend (by ${bucket})" not in analytics
    assert "<p>Sessions by hour of day, added up across the range.</p>" in analytics

    assert '<p class="chart-card-subtitle" id="trendChartSubtitle">Sessions per day.</p>' in personas
    assert '<p class="chart-card-subtitle">Sessions by hour of day, added up across the range.</p>' in personas
    assert ".chart-card-subtitle {" in css


def test_risk_trend_week_columns_name_only_days_inside_the_range():
    """A week column covers Monday to Sunday, so a range from Saturday 1 Aug
    showed "27 Jul". Week columns are now labelled and described by the
    days inside the applied range ("01 Aug", "01 Aug – 02 Aug 2026")."""
    html = (DASHBOARD_PUBLIC_PATH / "analytics.html").read_text(encoding="utf-8")

    assert "const { start, end } = weekSpanInRange(point.date, currentRange);" in html
    assert "const start = range && dayOf(range.from) > weekStart ? dayOf(range.from) : weekStart;" in html
    assert "const end = range && dayOf(range.to) < weekEnd ? dayOf(range.to) : weekEnd;" in html
    # Across New Year both ends carry their year ("28 Dec 2026 – 03 Jan 2027").
    assert "const startYear = start.getFullYear() !== end.getFullYear();" in html
    assert "tipLabel: `${formatShortDate(start, startYear)} – ${formatShortDate(end, true)}`" in html
    assert "Week of" not in html


def test_header_edge_is_visible_over_scrolling_content():
    """The fixed header's bottom line was #1f1f1f, almost invisible, so tables
    scrolling under it blurred into the bar. It is now #333 with a soft shadow."""
    css = (DASHBOARD_PUBLIC_PATH / "dashboard.css").read_text(encoding="utf-8")

    assert "  border-bottom: 1px solid #333;\n  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.45);" in css
