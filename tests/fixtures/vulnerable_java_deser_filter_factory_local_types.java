import java.io.InputStream;
import java.io.ObjectInputStream;
import static java.io.ObjectInputFilter.Config.*;

// Every line marked FLAG must be reported by java/no-unsafe-deserialization:
// a type or method declared in this file shadows the JDK's filter factory.
class Streams {
    static class ObjectInputFilter {
        static class Config {
            static Object createFilter(String p) {
                return null;
            }
        }
    }

    static Object createFilter(String p) {
        return null;
    }

    Object shadowedByLocalType(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }

    Object staticImportShadowedByOwnMethod(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
