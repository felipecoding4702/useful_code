# Codes for Mobile

```bash
#FRIDA
source frida-env/bin/activate
frida --version
Install command:
curl -s https://codeshare.frida.re/api/project/dzonerzy/fridantiroot | jq -r '.source' > fridantiroot.js
frida -U -f com.example -l ~/Documents/frida_shares/dzonerzy_antiroot.js

# ADB:
adb reverse tcp:8080 tcp:8080
adb shell pm list packages

adb shell "su -c 'pkill -f frida-server'"
adb shell "su -c '/data/local/tmp/frida-server &'"

```

Wifi Problems:

```bash
└─$ adb shell                     
r8q:/ $ su                                                                                                                                                          
r8q:/ # settings get global http_proxy
127.0.0.1:8080
r8q:/ # settings put global http_proxy :0
r8q:/ # settings put global global_http_proxy_host null
r8q:/ # settings put global global_http_proxy_port 0
r8q:/ # se

```

# Intercepting Flutter App

Traffic with PCAPdroid + gost + Burp + Frida

Setup used to intercept HTTPS traffic (including Flutter's own network stack) from the
com.example.app Android app on a rooted physical device (Samsung SM-G780G, Android 13),
using a Kali Linux host over USB/ADB.

## Why this chain was needed

- **ProxyDroid** Failed
- **PCAPdroid** uses Android's `VpnService` API instead of iptables, so it works regardless of
kernel netfilter support. But its traffic-redirection feature only supports **SOCKS5**, not
a direct HTTP proxy — so it can't point straight at Burp's listener.
- **gost** bridges that gap: it listens for SOCKS5 connections and forwards them to Burp's
standard HTTP proxy listener.
- **Flutter apps** don't use Android's system certificate store or system proxy settings —
they use their own bundled BoringSSL/Dart TLS stack. So even with traffic routed to Burp,
Flutter rejects Burp's CA unless its own native certificate validation is patched at runtime
via **Frida**.

## Full chain

```
Phone (PCAPdroid, VPN mode)
  → SOCKS5 (127.0.0.1:1080, via adb reverse)
  → gost (Kali)
  → HTTP proxy (127.0.0.1:8080)
  → Burp Suite
```

Frida (with `frida-server` on the phone) is used separately to patch the Flutter app's
in-process certificate validation so it accepts Burp's CA.

---

Check device connection:

```bash
adb devices
```

## Install Burp's CA certificate on the device

Export from Burp:
**Proxy → Options → Proxy Listeners → Import/Export CA certificate → Certificate in DER format**

Convert DER → PEM:

```bash
openssl x509 -inform DER -in cacert.der -out burp.pem
```

Push and install as a user cert:

```bash
adb push burp.pem /sdcard/Download/
```

On-device: **Settings → Security → Install from storage** → select `burp.pem` → confirm.

## Install PCAPdroid

```bash
adb install PCAPdroid_v1.9.1.apk
adb shell pm list packages | grep -i capture   # confirm: com.emanuelef.remote_capture
```

## Set up the SOCKS5 → HTTP bridge with gost

Install gost (or grab a prebuilt release binary if not in apt):

```bash
sudo apt install gost
```

Run gost, listening on `1080`, forwarding to Burp on `8080`:

```bash
gost -L=socks5://:1080 -F=http://127.0.0.1:8080
```

Leave this running in its own terminal for the whole session.

## 5. Tunnel the phone's SOCKS5 port to Kali over USB

```bash
adb reverse tcp:1080 tcp:1080
adb reverse --list   # confirm: UsbFfs tcp:1080 tcp:1080
```

## 6. Configure PCAPdroid on the phone

- **Settings → Traffic inspection → TLS decryption**: leave **OFF** (Burp handles TLS, not PCAPdroid)
- **Settings → Capture → Capture as root**: leave **OFF** (root capture mode disables SOCKS5 redirection entirely)
- **Settings → SOCKS5**:
    - **SOCKS5 redirection**: ON
    - **Proxy host**: `127.0.0.1`
    - **Proxy port**: `1080`

Start the capture (main Start/play button) → accept the VPN connection permission prompt.

## Verify the chain works

On the phone, browse to `http://example.com`.

Check the `gost` terminal — should log a new connection:

```
[socks5] 127.0.0.1:xxxxx -> socks5://:1080 -> 1@http://127.0.0.1:8080 -> <destination>
```

Check **Burp → Proxy → HTTP history** — the request to `example.com` should appear.

> Note: remove any manually-set Wi-Fi proxy on the device (`Settings → Wi-Fi → Modify network → Advanced → Proxy`) before testing — running a system proxy *and* PCAPdroid's VPN redirection
at the same time can cause conflicts, and it's not needed once PCAPdroid is active.
> 

---

## Bypassing Flutter's own certificate validation (Frida)

# Automatic iptables

---

## Using ProxyDroid

1. Configured ProxyDroid:
    - Host: `127.0.0.1` when using
    `adb reverse`
    - Port: `8080`
    - Proxy Type: `HTTP`
2. Set up `adb reverse` as an alternative to IP-based routing:
    
    ```bash
    adb reverse tcp:8080 tcp:8080
    adb reverse --list
    ```
    
3. Confirmed Burp's listener bound to all interfaces:
**Proxy → Options → Proxy Listeners → Edit → Binding → All interfaces**
4. Ruled out Windows Firewall as a factor:
    
    ```powershell
    netsh advfirewall set allprofiles state off   # (elevated PowerShell)
    ```
    

---

## Manualy setting the Table

Instead of using Proxydroid to set the IPtables for you, you may just use shell commands commands in order top set the IP tables, and if further detection you should use a anti_ssl_pinning_fluter

Linux and Android need to be in the same WI-FI

```bash
ifconfig #to check the IPadress
```

Check for rechability from androidkali

```bash
adb shell ping -c 3 192.168.0.18
```

Set Up Iptables

```bash
adb shell
su

iptables -t nat -F
iptables -t nat -A PREROUTING -p tcp --dport 443 -j DNAT --to-destination XX.XX.XX:8080
iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination XX.XX.XX:8080
iptables -t nat -A POSTROUTING -j MASQUERADE

#check if changes were applied
iptables -t nat -L -n -v
```

Set Up Burp

```bash
All interfaces
Invisible Proxy ON
```

Check for Phone browswer request

```bash
adb shell am start -a android.intent.action.VIEW -d "https://example.com"
```

Clean IP tables

```bash
adb shell
su
iptables -t nat -F
```

## Script for Fluter bypass

```jsx
/**

A Frida script that disables Flutter's TLS verification

This script works on Android x86, Android x64 and iOS x64. It uses pattern matching to find [ssl_verify_peer_cert in handshake.cc](https://github.com/google/boringssl/blob/master/ssl/handshake.cc#L323)

If the script doesn't work, take a look at https://github.com/NVISOsecurity/disable-flutter-tls-verification#warning-what-if-this-script-doesnt-work 

*/

// Configuration object containing patterns to locate the ssl_verify_peer_cert function for different platforms and architectures.
var config = {
    "ios":{
        "modulename": "Flutter",
        "patterns":{
            "arm64": [
                // First pattern is actually for macos
                { pattern: "FF 83 01 D1 FA 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 7B 05 A9 FD 43 01 91 F4 03 00 AA 68 31 00 F0 08 01 40 F9 08 01 40 F9 E8 07 00 F9", retval: 0 },
                { pattern: "FF 83 01 D1 FA 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 7B 05 A9 FD 43 01 91 F? 03 00 AA ?? 0? 40 F? ?8 ?? 40 F9 ?? ?? 4? F9 ?? 00 00", retval: 0 },
                { pattern: "FF 43 01 D1 F8 5F 01 A9 F6 57 02 A9 F4 4F 03 A9 FD 7B 04 A9 FD 03 01 91 F3 03 00 AA 14 00 40 F9 88 1A 40 F9 15 E9 40 F9 B5 00 00 B4 B6 46 40 F9", retval: 0 },

            ],
        },
    },
    "android":{
        "modulename": "libflutter.so",
        "patterns":{
            "arm64": [
                { pattern: "F? 0F 1C F8 F? 5? 01 A9 F? 5? 02 A9 F? ?? 03 A9 ?? ?? ?? ?? 68 1A 40 F9", retval: 0 },
                { pattern: "F? 43 01 D1 FE 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 13 00 40 F9 F4 03 00 AA 68 1A 40 F9", retval: 0 },
                { pattern: "FF 43 01 D1 FE 67 01 A9 ?? ?? 06 94 ?? 7? 06 94 68 1A 40 F9 15 15 41 F9 B5 00 00 B4 B6 4A 40 F9", retval: 0 },
                // This one matches ssl_crypto_x509_session_verify_cert_chain (bool, 1 = verified) instead of
                // ssl_verify_peer_cert (ssl_verify_result_t, 0 = ok), so it needs retval: 1
                { pattern: "FF ?3 01 D1 F? ?? 01 A9 ?? ?? ?? 94 ?? ?? ?? 52 48 00 00 39 1A 50 40 F9 DA 02 00 B4 48 03 40 F9", retval: 1 },
            ],
            "arm": [
                { pattern: "2D E9 F? 4? D0 F8 00 80 81 46 D8 F8 18 00 D0 F8", retval: 0 },
            ],
            "x64": [
                { pattern: "55 41 57 41 56 41 55 41 54 53 50 49 89 F? 4? 8B ?? 4? 8B 4? 30 4C 8B ?? ?? 0? 00 00 4D 85 ?? 74 1? 4D 8B", retval: 0 },
                { pattern: "55 41 57 41 56 41 55 41 54 53 48 83 EC 18 49 89 FF 48 8B 1F 48 8B 43 30 4C 8B A0 28 02 00 00 4D 85 E4 74", retval: 0 },
                { pattern: "55 41 57 41 56 41 55 41 54 53 48 83 EC 18 49 89 FE 4C 8B 27 49 8B 44 24 30 48 8B 98 D0 01 00 00 48 85 DB", retval: 0 }
            ],
            "x86":[
                { pattern: "55 89 E5 53 57 56 83 E4 F0 83 EC 20 E8 00 00 00 00 5B 81 C3 2B 79 66 00 8B 7D 08 8B 17 8B 42 18 8B 80 88 01", retval: 0 }
            ]

        }
    },
    "windows": {
        "modulename": "flutter_windows.dll",
        "patterns":{
            "x64":[
                { pattern: "41 57 41 56 41 55 41 54 56 57 53 48 83 EC 40 4? 89 CF 48 8B 05 ?? ?? ?? 00 48 31 E0 48 89 44 24 38 4? 8B 31 4? 8B", retval: 0 },
                { pattern: "41 57 41 56 41 55 41 54 56 57 55 53 48 83 EC 38 48 89 CF 48 8B 05 20 45 C6 00 48 31 E0 48 89 44 24 30 48 8B 31 48", retval: 0 },
            ]
        }
    },
    "linux":{
        "modulename": "libflutter_linux_gtk.so",
        "patterns":{
            "x64":[
                // This one actually matches android x64 too
                { pattern: "55 41 57 41 56 41 55 41 54 53 48 83 EC 18 49 89 FE 4C 8B 27 49 8B 44 24 30 48 8B 98 D0 01 00 00 48 85 DB", retval: 0 }
            ]
        }
    }
};

console.log("[+] Pattern version: Jun 17 2026")
console.log("[+] Arch:", Process.arch)
console.log("[+] Platform: ", Process.platform)
// Flag to check if TLS validation has already been disabled
var TLSValidationDisabled = false;
var flutterLibraryFound = false;
var tries = 0;
var maxTries = 5;
var timeout = 1000;
var androidBypass = false;
disableTLSValidation();

// Main function to disable TLS validation for Flutter
function disableTLSValidation() {

    // Stop if ready
    if (TLSValidationDisabled) return;

    tries ++;
    if(tries > maxTries && !androidBypass){
        console.warn(`\n`)
        console.warn('[!] Flutter library not found. Possible reasons:');
        console.warn('[!] - The application does not use Flutter');
        console.warn('[!] - The application has not loaded the Flutter library yet');
        console.warn('[!] - You are using an emulator + gadget (https://github.com/NVISOsecurity/disable-flutter-tls-verification/issues/43)');
        console.warn('[!] The script will continue, but is likely to fail');
        console.warn(`\n`)
        androidBypass = true;
    }else{
        // No module found yet
        if(m == null){
            if(androidBypass){
                // But we are in bypass mode and are looking for the ssl_verify_peer_certy anyway
                console.log(`[ ] Locating ssl_verify_peer_cert (${tries}/${maxTries})`)
            }
            else{
                // Still looking for flutter lib
                console.log(`[ ] Locating Flutter library ${tries}/${maxTries}`);
            }
        }
        else
        {
            // Module has been located
            console.log(`[ ] Locating ssl_verify_peer_cert (${tries}/${maxTries})`)
        }
    }
    

    // Figure out which patterns to use
    var platformConfig = {}
    if(Java.available){
        platformConfig = config["android"]
    }
    else if(Process.platform === 'darwin'){
        platformConfig = config["ios"]
    }
    else if(Process.platform in config){
        platformConfig = config[Process.platform]
    }
    else{
        console.log(`[!] Platform not supported: ${Process.platform}`)
    }

    var m = Process.findModuleByName(platformConfig["modulename"]);

    if (m === null && !androidBypass) {
        setTimeout(disableTLSValidation, timeout);
        return;
    }
    else{
        if(!androidBypass){
            console.log(`[+] Flutter library located`)
        }
        // reset counter so that searching for ssl_verify_peer_cert also gets x attempts
        if(flutterLibraryFound == false){
            flutterLibraryFound = true;
            tries = 0;
        }
    }

    if (Process.arch in platformConfig["patterns"])
    {
        var ranges;
        if(Java.available){
            // On Android, getting ranges from the loaded module is buggy, so we revert to Process.enumerateRanges
            ranges = Process.enumerateRanges({protection: 'r-x'}).filter(isFlutterRange)
        }else{
            // On iOS, there's no issue
            ranges = m.enumerateRanges('r-x')
        }

        findAndPatch(ranges, platformConfig["patterns"][Process.arch], Java.available && Process.arch == "arm" ? 1 : 0);
    }
    else
    {
        console.log('[!] Processor architecture not supported: ', Process.arch);
    }

    if (!TLSValidationDisabled)
    {        
        if (tries == maxTries)
        {
            if(androidBypass){
                console.warn(`\n`)
                console.warn(`[!] No function matching ssl_verify_peer_cert could be found.`)
                console.warn(`[!] If you are sure that the application is using Flutter, please open an issue:`)
                console.warn(`[!] https://github.com/NVISOsecurity/disable-flutter-tls-verification/issues`)
                console.warn(`\n`)
            }else{
                console.warn(`\n`)
                console.error(`[!] libFlutter was found, but ssl_verify_peer_cert could not be located`)
                console.error(`Please open an issue at https://github.com/NVISOsecurity/disable-flutter-tls-verification/issues`);
                console.warn(`\n`)
            }
            // Not really, but we give up
            TLSValidationDisabled = true
        }
    }
}

// Find and patch the method in memory to disable TLS validation
function findAndPatch(ranges, patterns, thumb) {
   
    ranges.forEach(range => {
        patterns.forEach(({pattern, retval}) => {
            var matches = Memory.scanSync(range.base, range.size, pattern);
            matches.forEach(match => {
                var info = DebugSymbol.fromAddress(match.address)
                if(info.name){
                    console.log(`[+] ssl_verify_peer_cert found at offset: ${info.name || match.address}`);
                }else{

                    console.log(`[+] ssl_verify_peer_cert found at location: ${match.address}`);
                }
                TLSValidationDisabled = true;
                hook_ssl_verify_peer_cert(match.address.add(thumb), retval);
                console.log('[+] ssl_verify_peer_cert has been patched')

            });
            if(matches.length > 1){
                console.log('[!] Multiple matches detected. This can have a negative impact and may crash the app. Please open a ticket')
            }
        });
        
    });
    
    // Try again. disableTLSValidation will not do anything if TLSValidationDisabled = true
    setTimeout(disableTLSValidation, timeout);
}

function isFlutterRange(range){
    if(androidBypass) return true;

    var address = range.base
    var info = DebugSymbol.fromAddress(address)
    if(info.moduleName != null){
        if(info.moduleName.toLowerCase().includes("flutter")){
            return true;
        }
    }
    return false;
}

// Replace the target function's implementation to effectively disable the TLS check
function hook_ssl_verify_peer_cert(address, retval) {
    Interceptor.replace(address, new NativeCallback((pathPtr, flags) => {
        return retval;
    }, 'int', ['pointer', 'int']));
}
```
