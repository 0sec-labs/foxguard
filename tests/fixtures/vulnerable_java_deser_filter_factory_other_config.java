import java.io.InputStream;
import java.io.ObjectInputStream;
import com.acme.Config;

// Every line marked FLAG must be reported by java/no-unsafe-deserialization:
// `Config` is imported from a project package, not java.io.ObjectInputFilter.
class Streams {
    Object importedOtherConfig(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
