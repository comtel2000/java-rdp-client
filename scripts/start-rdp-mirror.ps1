<#
.SYNOPSIS
    Starts a Windows Desktop Sharing (IRDPSRAPISharingSession) mirror host on the guest desktop.
.DESCRIPTION
    Creates an RdpComApi.RDPSession COM server, optionally pins the listening TCP port,
    prints the invitation ConnectionString XML, and automatically grants the configured
    control level (Interactive by default) to connecting viewers so both local and remote
    users share and control the same desktop session.
#>
[CmdletBinding()]
param(
    [Parameter()][ValidateRange(0, 65535)]
    [int]$Port = 3391,

    [Parameter()]
    [string]$Password = '',

    [Parameter()]
    [string]$AuthId = 'java-rdp-client',

    [Parameter()]
    [string]$GroupName = 'java-rdp-client-mirror',

    [Parameter()][ValidateRange(1, 32)]
    [int]$AttendeeLimit = 4,

    [Parameter()][ValidateRange(0, 5)]
    [int]$ControlLevel = 3,

    [Parameter()][ValidateSet(16, 24, 32)]
    [int]$ColorDepth = 32,

    [Parameter()][ValidateRange(0, 65535)]
    [int]$HttpPort = 0,

    [Parameter()][ValidateRange(0, 86400)]
    [int]$DurationSeconds = 0,

    [switch]$AllowEmptyPassword,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

# COM IRDPSRAPISharingSession requires an STA thread with a message pump.
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
    $relaunchArgs = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-Sta',
        '-File', $PSCommandPath,
        '-Port', $Port,
        '-AuthId', $AuthId,
        '-GroupName', $GroupName,
        '-AttendeeLimit', $AttendeeLimit,
        '-ControlLevel', $ControlLevel,
        '-ColorDepth', $ColorDepth,
        '-HttpPort', $HttpPort,
        '-DurationSeconds', $DurationSeconds
    )
    if ($Password -ne '') {
        $relaunchArgs += @('-Password', $Password)
    }
    if ($AllowEmptyPassword) {
        $relaunchArgs += '-AllowEmptyPassword'
    }
    if ($Quiet) {
        $relaunchArgs += '-Quiet'
    }
    & powershell.exe @relaunchArgs
    exit $LASTEXITCODE
}

Add-Type -AssemblyName System.Windows.Forms

if ($Password -eq '' -and -not $AllowEmptyPassword) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] 12
    $rng.GetBytes($buf)
    $Password = [Convert]::ToBase64String($buf).TrimEnd('=')
}

$sinkCode = @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

[ComImport, Guid("98a97042-6698-40e9-8efd-b3200990004b"), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
public interface IRdpSessionEventsSink {
    [DispId(301)] void OnAttendeeConnected([MarshalAs(UnmanagedType.IDispatch)] object pAttendee);
    [DispId(302)] void OnAttendeeDisconnected([MarshalAs(UnmanagedType.IDispatch)] object pDisconnectInfo);
    [DispId(303)] void OnAttendeeUpdate([MarshalAs(UnmanagedType.IDispatch)] object pAttendee);
    [DispId(304)] void OnError([MarshalAs(UnmanagedType.Struct)] object ErrorInfo);
    [DispId(305)] void OnConnectionEstablished();
    [DispId(306)] void OnConnectionTerminated(int discReason, int extendedInfo);
    [DispId(307)] void OnConnectionAuthenticated();
    [DispId(308)] void OnConnectionFailed();
    [DispId(309)] void OnControlLevelChangeRequest([MarshalAs(UnmanagedType.IDpatch)] object pAttendee, int RequestedLevel);
}

[ClassInterface(ClassInterfaceType.None)]
public class RdpMirrorSink : IRdpSessionEventsSink {
    private readonly int _defaultControlLevel;
    private readonly dynamic _session;

    public RdpMirrorSink(object session, int defaultControlLevel) {
        _session = session;
        _defaultControlLevel = defaultControlLevel;
    }

    public void OnAttendeeConnected(object attendee) {
        try {
            dynamic a = attendee;
            a.ControlLevel = _defaultControlLevel;
            Console.WriteLine("EVENT:ATTENDEE_CONNECTED id=" + a.Id + " controlLevel=" + _defaultControlLevel + " name=" + a.RemoteName);
        } catch (Exception ex) {
            Console.WriteLine("EVENT:ATTENDEE_ERROR msg=" + ex.Message);
        }
        Console.Out.Flush();
    }

    public void OnAttendeeDisconnected(object disconnectInfo) {
        try {
            dynamic d = disconnectInfo;
            Console.WriteLine("EVENT:ATTENDEE_DISCONNECTED reason=" + d.Reason + " code=" + d.Code);
        } catch {
            Console.WriteLine("EVENT:ATTENDEE_DISCONNECTED");
        }
        Console.Out.Flush();
    }

    public void OnAttendeeUpdate(object attendee) {
        try {
            dynamic a = attendee;
            Console.WriteLine("EVENT:ATTENDEE_UPDATE id=" + a.Id + " controlLevel=" + a.ControlLevel);
            Console.Out.Flush();
        } catch {}
    }

    public void OnError(object errorInfo) {
        Console.WriteLine("EVENT:ERROR detail=" + errorInfo);
        Console.Out.Flush();
    }

    public void OnConnectionEstablished() {
        Console.WriteLine("EVENT:CONNECTION_ESTABLISHED");
        Console.Out.Flush();
    }

    public void OnConnectionTerminated(int discReason, int extendedInfo) {
        Console.WriteLine("EVENT:CONNECTION_TERMINATED reason=" + discReason + " ext=0x" + extendedInfo.ToString("X"));
        Console.Out.Flush();
    }

    public void OnConnectionAuthenticated() {
        Console.WriteLine("EVENT:CONNECTION_AUTHENTICATED");
        Console.Out.Flush();
    }

    public void OnConnectionFailed() {
        Console.WriteLine("EVENT:CONNECTION_FAILED");
        Console.Out.Flush();
    }

    public void OnControlLevelChangeRequest(object attendee, int requestedLevel) {
        try {
            int granted = requestedLevel <= _defaultControlLevel ? requestedLevel : _defaultControlLevel;
            _session.SendControlLevelChangeResponse(attendee, granted, 0);
            Console.WriteLine("EVENT:CONTROL_LEVEL_RESPONSE granted=" + granted + " requested=" + requestedLevel);
        } catch (Exception ex) {
            Console.WriteLine("EVENT:CONTROL_LEVEL_ERROR msg=" + ex.Message);
        }
        Console.Out.Flush();
    }

    public static int Advise(object comObj, RdpMirrorSink sink) {
        IConnectionPointContainer cpc = (IConnectionPointContainer)comObj;
        Guid g = new Guid("98a97042-6698-40e9-8efd-b3200990004b");
        IConnectionPoint cp;
        cpc.FindConnectionPoint(ref g, out cp);
        int cookie;
        cp.Advise(sink, out cookie);
        return cookie;
    }
}
'@

$sinkCode = $sinkCode.Replace('UnmanagedType.IDpatch', 'UnmanagedType.IDispatch')
Add-Type -TypeDefinition $sinkCode -ReferencedAssemblies Microsoft.CSharp

$session = New-Object -ComObject RdpComApi.RDPSession
if ($Port -gt 0) {
    $session.Properties.Property('PortId') = $Port
}
try {
    $session.colordepth = $ColorDepth
} catch {
    # Ignore if host desktop enforces native color depth
}

$sink = New-Object RdpMirrorSink($session, $ControlLevel)
$null = [RdpMirrorSink]::Advise($session, $sink)

$listener = $null
$httpTimer = $null
try {
    $session.Open()
    $invitation = $session.Invitations.CreateInvitation($AuthId, $GroupName, $Password, $AttendeeLimit)
    $connXml = $invitation.ConnectionString

    if ($HttpPort -gt 0) {
        $listener = New-Object System.Net.HttpListener
        try {
            $listener.Prefixes.Add("http://+:$HttpPort/")
            $listener.Start()
        } catch {
            $listener = New-Object System.Net.HttpListener
            $listener.Prefixes.Add("http://127.0.0.1:$HttpPort/")
            $listener.Start()
        }
        $xmlBytes = [System.Text.Encoding]::UTF8.GetBytes($connXml)
        $pendingCtx = $listener.GetContextAsync()
        $httpTimer = New-Object System.Windows.Forms.Timer
        $httpTimer.Interval = 40
        $httpTimer.Add_Tick({
            while ($pendingCtx -ne $null -and $pendingCtx.IsCompleted) {
                try {
                    $ctx = $pendingCtx.GetAwaiter().GetResult()
                    $path = $ctx.Request.Url.AbsolutePath
                    if ($path -eq '/invitation' -or $path -eq '/') {
                        $ctx.Response.ContentType = 'application/xml; charset=utf-8'
                        $ctx.Response.ContentLength64 = $xmlBytes.Length
                        $ctx.Response.OutputStream.Write($xmlBytes, 0, $xmlBytes.Length)
                    } else {
                        $ctx.Response.StatusCode = 404
                    }
                    $ctx.Response.OutputStream.Close()
                } catch {
                    # Ignore single request failures
                }
                if ($listener -ne $null -and $listener.IsListening) {
                    $pendingCtx = $listener.GetContextAsync()
                } else {
                    $pendingCtx = $null
                    break
                }
            }
        })
        $httpTimer.Start()
    }

    if (-not $Quiet) {
        Write-Output "PORT:$Port"
        Write-Output "PASSWORD:$Password"
        Write-Output "AUTH_ID:$AuthId"
        Write-Output "CONTROL_LEVEL:$ControlLevel"
        if ($HttpPort -gt 0) {
            Write-Output "HTTP_PORT:$HttpPort"
        }
    }
    Write-Output "INVITATION_XML:$connXml"
    Write-Output "READY"
    [Console]::Out.Flush()

    if ($DurationSeconds -gt 0) {
        $timer = New-Object System.Windows.Forms.Timer
        $timer.Interval = $DurationSeconds * 1000
        $timer.Add_Tick({
            $timer.Stop()
            [System.Windows.Forms.Application]::ExitThread()
        })
        $timer.Start()
    }

    [System.Windows.Forms.Application]::Run()
} finally {
    if ($httpTimer -ne $null) {
        try { $httpTimer.Stop() } catch {}
    }
    if ($listener -ne $null) {
        try { $listener.Stop() } catch {}
        try { $listener.Close() } catch {}
    }
    if ($session -ne $null) {
        try { $session.Close() } catch {}
    }
}
