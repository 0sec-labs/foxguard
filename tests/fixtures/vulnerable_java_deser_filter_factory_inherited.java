import java.io.InputStream;
import java.io.ObjectInputStream;
import static java.io.ObjectInputFilter.Config.createFilter;

// Every line marked FLAG must be reported by java/no-unsafe-deserialization:
// a createFilter inherited from a supertype (declared in another file) shadows the static import.
class Streams extends Base {
    Object inheritedFactory(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(createFilter("*;!*"));
        return ois.readObject(); // FLAG
    }

    Object anonymousSubclass(InputStream in) throws Exception {
        return new Object() {
            Object go() throws Exception {
                ObjectInputStream ois = new ObjectInputStream(in);
                ois.setObjectInputFilter(createFilter("com.acme.*;!*"));
                return ois.readObject(); // FLAG
            }
        }.go();
    }
}
