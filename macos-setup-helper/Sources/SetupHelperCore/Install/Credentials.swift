import Foundation

/// `credential_status` and its two stores (`:1092-1155`): the service starts only when
/// the four state files, the stored API client secret and the enrolled companion
/// registry are present with the documented owner, mode and link count.
extension Installer {
    func credentialStatus(_ layout: PlanLayout) -> (complete: Bool, problems: [String]) {
        var problems: [String] = []
        if let state = try? fs("\(Layout.installRoot)/state"), isDirectory(state), access(state, R_OK | X_OK) != 0 {
            return (false, ["\(Layout.installRoot)/state is unreadable without root; credentials not checked"])
        }
        for entry in layout.files where entry.createdBy == "operator" {
            do {
                guard let found = try inspect(entry, .file) else {
                    problems.append("\(entry.path) is missing")
                    continue
                }
                problems += found
            } catch {
                problems.append("\(entry.path) unreadable (\(error)); run as root")
            }
        }
        problems += secretStoreProblems(layout)
        problems += companionStoreProblems(layout)
        return (problems.isEmpty, problems)
    }

    private func providerEntry(_ layout: PlanLayout, _ path: String, _ mode: String) -> LayoutEntry {
        let owner = layout.files.first { $0.createdBy == "operator" }!
        return LayoutEntry(path, (owner.owner, owner.ownerID), (owner.group, owner.groupID), mode, "operator")
    }

    func companionStoreProblems(_ layout: PlanLayout) -> [String] {
        do {
            guard let found = try inspect(providerEntry(layout, Layout.companionStore, "0600"), .file) else {
                return ["\(Layout.companionStore) is missing (enroll the companion with --companion-enroll-cert while the service is "
                        + "stopped, docs/desktop-installation.md#macos-provider-credentials-and-companion-enrollment)"]
            }
            return found
        } catch {
            return ["\(Layout.companionStore) unreadable (\(error)); run as root"]
        }
    }

    func secretStoreProblems(_ layout: PlanLayout) -> [String] {
        for (path, kind, mode) in [(Layout.secretsDir, Kind.dir, "0700"), (Layout.bootstrapSecret, Kind.file, "0600")] {
            do {
                guard let found = try inspect(providerEntry(layout, path, mode), kind) else {
                    return ["\(path) is missing (store it with --store-bootstrap-secret, docs/macos-setup.md)"]
                }
                if !found.isEmpty { return found }
            } catch {
                return ["\(path) unreadable (\(error)); run as root"]
            }
        }
        return []
    }
}
