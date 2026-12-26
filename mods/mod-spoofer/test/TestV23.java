import com.rei.modspoofer.NeoForgeAutoRetry;
public class TestV23 {
    public static void main(String[] args) {
        NeoForgeAutoRetry.resetForTests();
        // 1. Non-NeoForge disconnect should NOT schedule retry
        if (NeoForgeAutoRetry.onConfigDisconnect("1.2.3.4:25565", "You are not whitelisted!")) {
            throw new AssertionError("whitelist must not trigger retry");
        }
        // 2. First NeoForge incompatible disconnect schedules retry #1
        if (!NeoForgeAutoRetry.onConfigDisconnect("1.2.3.4:25565", "Incompatible client! Please use NeoForge 21.1.268")) {
            throw new AssertionError("first NeoForge incompat must schedule retry");
        }
        if (!NeoForgeAutoRetry.isRetryScheduled()) throw new AssertionError("expected retry scheduled");
        // 3. Same unchanged profile hash stops retrying immediately (no infinite loop!)
        if (NeoForgeAutoRetry.onConfigDisconnect("1.2.3.4:25565", "Incompatible client! Please use NeoForge 21.1.268")) {
            throw new AssertionError("unchanged profile must stop retrying");
        }
        // 4. Joined world clears state
        NeoForgeAutoRetry.onJoinedWorld();
        if (NeoForgeAutoRetry.isRetryScheduled()) throw new AssertionError("joined must clear retry");
        // 5. Disabled config suppresses retry
        NeoForgeAutoRetry.setEnabled(false);
        if (NeoForgeAutoRetry.onConfigDisconnect("9.9.9.9:25565", "Incompatible client! Please use NeoForge 21.1.268")) {
            throw new AssertionError("disabled flag must block retry");
        }
        System.out.println("ALL_V23_TESTS_PASSED");
    }
}