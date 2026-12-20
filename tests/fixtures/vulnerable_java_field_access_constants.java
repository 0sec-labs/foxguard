import java.io.File;
import java.util.ArrayList;
import java.util.List;

// An UPPER_SNAKE field access is a constant only when it resolves to a
// `static final` field fixed in source. Every marked line must be flagged.
public class VulnerableFieldAccessConstants {
    static class Holder {
        static String MUTABLE_DIR = "/srv/data";
        static final String ENV_DIR = System.getenv("DATA_DIR");
        static final List<String> ROOTS = new ArrayList<>();
        final String INSTANCE_DIR = "/srv/data";
    }

    // An interface field is implicitly final, but this one is read from the environment.
    interface EnvLimits {
        String LIMIT_DIR = System.getenv("LIMIT_DIR");
    }

    void interfaceFromEnvironment() {
        new File(EnvLimits.LIMIT_DIR); // FLAG
    }

    void nonFinalStatic() {
        new File(Holder.MUTABLE_DIR); // FLAG
    }

    void environmentInitialiser() {
        new File(Holder.ENV_DIR); // FLAG
    }

    void mutableCollection() {
        new File(Holder.ROOTS.get(0)); // FLAG
    }

    // The words static final inside an annotation argument do not make a field a constant.
    static class Annotated {
        @SuppressWarnings("static final")
        static String ANNOTATED_DIR = "/srv/data";
    }

    void annotationMentionsStaticFinal() {
        new File(Annotated.ANNOTATED_DIR); // FLAG
    }

    void instanceField(Holder holder) {
        new File(holder.INSTANCE_DIR); // FLAG
    }
}
