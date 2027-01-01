import java.io.File;

// `static final` constants fixed in source, used through a field access, stay quiet.
public class SafeFieldAccessConstants {
    static final String BASE_DIR = "/srv";

    static class Config {
        static final String ROOT_DIR = "/srv/data";
        static final String LOG_DIR = ROOT_DIR + "/logs";
    }

    interface Limits {
        String LIMIT_DIR = "/srv/limits";
    }

    enum Mode {
        READ,
        WRITE
    }

    void interfaceAndEnum() {
        new File(Limits.LIMIT_DIR);
        new File(Mode.READ);
    }

    static class AnnotatedConstant {
        @SuppressWarnings("unused")
        static final String ANNOTATED_ROOT = "/srv/annotated";
    }

    void annotatedStaticFinal() {
        new File(AnnotatedConstant.ANNOTATED_ROOT);
    }

    void staticFinal() {
        new File(Config.ROOT_DIR);
        new File(Config.LOG_DIR);
        new File(SafeFieldAccessConstants.BASE_DIR);
        new File(this.BASE_DIR);
    }
}
