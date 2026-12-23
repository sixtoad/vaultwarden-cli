package dev.vaultwarden.companionslice;

import android.content.pm.PackageManager;
import io.flutter.embedding.android.FlutterFragmentActivity;
import io.flutter.embedding.engine.FlutterEngine;
import io.flutter.plugin.common.BinaryMessenger;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;
import java.io.File;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The phone identity device test's activity (design §10.1): the product's own
 * {@link ProviderChannel}, plus a helper channel saying what only native code
 * can about the stored key. Compiled only with the phoneIdentityTest Gradle
 * property, into an app with its own id, whose Keystore entries are its own.
 * Java, so the debug Java source set takes it under either Kotlin plugin.
 */
public final class IdentityTestActivity extends FlutterFragmentActivity {
    private ProviderChannel provider;
    private MethodChannel helper;

    @Override
    public void configureFlutterEngine(FlutterEngine engine) {
        super.configureFlutterEngine(engine);
        BinaryMessenger messenger = engine.getDartExecutor().getBinaryMessenger();
        provider = new ProviderChannel(this, messenger);
        helper = new MethodChannel(messenger, "dev.vaultwarden.companionSlice/identityTest");
        helper.setMethodCallHandler(this::handle);
    }

    @Override
    public void cleanUpFlutterEngine(FlutterEngine engine) {
        if (provider != null) provider.dispose();
        if (helper != null) helper.setMethodCallHandler(null);
        provider = null;
        helper = null;
        super.cleanUpFlutterEngine(engine);
    }

    private void handle(MethodCall call, MethodChannel.Result result) {
        // Refuse in an app that is not the test app, whatever built it.
        if (!getPackageName().endsWith(".identitytest")) {
            result.notImplemented();
            return;
        }
        try {
            switch (call.method) {
                case "reset":
                    result.success(reset());
                    break;
                case "report":
                    result.success(report());
                    break;
                default:
                    result.notImplemented();
            }
        } catch (Exception error) {
            // Never exception text.
            result.error("probe_failed", null, null);
        }
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    private static List<String> aliases(KeyStore store) throws Exception {
        List<String> own = new ArrayList<>();
        for (String alias : Collections.list(store.aliases())) {
            if (alias.startsWith(ClientIdentity.ALIAS_PREFIX)) own.add(alias);
        }
        return own;
    }

    /** Deletes this app's client identity keys and saved provider. */
    private int reset() throws Exception {
        KeyStore store = keyStore();
        List<String> old = aliases(store);
        for (String alias : old) store.deleteEntry(alias);
        File directory = new File(getNoBackupFilesDir(), "provider");
        File[] files = directory.listFiles();
        if (files != null) {
            for (File file : files) {
                if (!file.delete()) throw new IllegalStateException();
            }
        }
        return old.size();
    }

    private Map<String, Object> report() throws Exception {
        KeyStore store = keyStore();
        List<String> own = aliases(store);
        Map<String, Object> reply = new HashMap<>();
        reply.put("keys", own.size());
        reply.put("level", own.isEmpty() ? "none" : level((PrivateKey) store.getKey(own.get(0), null)));
        reply.put("strongBox", getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE));
        return reply;
    }

    /** The level the product's own policy check reads ({@code KeyInfo}). */
    private static String level(PrivateKey key) {
        switch (PhoneIdentity.INSTANCE.facts(key).getSecurityLevel()) {
            case KeyProps.SECURITY_LEVEL_STRONGBOX: return "strongbox";
            case KeyProps.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "tee";
            case KeyProps.SECURITY_LEVEL_SOFTWARE: return "software";
            default: return "unknown";
        }
    }
}
