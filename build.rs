#[cfg(windows)]
extern crate winres;

fn main() {
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();

        // Embed an application manifest to request Administrator privileges.
        // This is strictly required for accessing memory of other processes (RWX Hunter),
        // querying system tokens (Token Scout), and reading the Security log (Event Gap Detector).
        let manifest = r#"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
    <assemblyIdentity 
        version="1.0.0.0"
        processorArchitecture="*"
        name="Outrider.Scout.Engine"
        type="win32"
    />
    <description>Outrider Triage and Reconnaissance Scout</description>
    <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
        <security>
            <requestedPrivileges>
                <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
            </requestedPrivileges>
        </security>
    </trustInfo>
</assembly>
"#;

        res.set_manifest(manifest);

        // Optional: You can also set a custom icon for your executable here
        // res.set_icon("assets/outrider_icon.ico");

        // Compile the resources into the executable
        if let Err(e) = res.compile() {
            eprintln!("Failed to compile Windows resources: {}", e);
        }
    }
}
