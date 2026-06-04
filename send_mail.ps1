param(
    [Parameter(Mandatory = $true)]
    [string] $PayloadPath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $PayloadPath)) {
    throw "Mail payload file was not found."
}

$payload = Get-Content -LiteralPath $PayloadPath -Raw | ConvertFrom-Json

$smtp = $payload.smtp

$hostName = if ($env:APP_SMTP_HOST) { $env:APP_SMTP_HOST } else { [string] $smtp.host }
$portText = if ($env:APP_SMTP_PORT) { $env:APP_SMTP_PORT } else { [string] $smtp.port }
$username = if ($env:APP_SMTP_USERNAME) { $env:APP_SMTP_USERNAME } else { [string] $smtp.username }
$password = if ($env:APP_SMTP_PASSWORD) { $env:APP_SMTP_PASSWORD } else { [string] $smtp.password }
$from = if ($env:APP_SMTP_FROM) { $env:APP_SMTP_FROM } else { [string] $smtp.from }
$fromName = if ($env:APP_SMTP_FROM_NAME) { $env:APP_SMTP_FROM_NAME } else { [string] $smtp.from_name }

if ([string]::IsNullOrWhiteSpace($hostName) -or
    [string]::IsNullOrWhiteSpace($portText) -or
    [string]::IsNullOrWhiteSpace($username) -or
    [string]::IsNullOrWhiteSpace($password) -or
    [string]::IsNullOrWhiteSpace($from)) {
    throw "SMTP environment variables are incomplete."
}

$port = [int] $portText
$message = [System.Net.Mail.MailMessage]::new()
$message.From = [System.Net.Mail.MailAddress]::new($from, $(if ($fromName) { $fromName } else { "Hiring System" }))
$message.To.Add([string] $payload.to)
$message.Subject = [string] $payload.subject
$message.Body = [string] $payload.body
$message.IsBodyHtml = $true
$message.BodyEncoding = [System.Text.Encoding]::UTF8
$message.SubjectEncoding = [System.Text.Encoding]::UTF8

$client = [System.Net.Mail.SmtpClient]::new($hostName, $port)
$client.EnableSsl = $true
$client.Credentials = [System.Net.NetworkCredential]::new($username, $password)
$client.Send($message)

"sent"
