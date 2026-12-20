import java.io.InputStream;
import java.io.ObjectInputStream;

// Every line marked FLAG must be reported by java/no-unsafe-deserialization:
// nothing imports the JDK's ObjectInputFilter, so the name is a project class.
class Streams {
    Object notImported(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }

    Object unknownReceiver(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(Filters.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
