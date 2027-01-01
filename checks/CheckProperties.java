import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
class CheckProperties {
    public static void main(String[] args) throws Exception {
        var props = new Properties();
        try (var reader = Files.newBufferedReader(Path.of(args[0]), StandardCharsets.UTF_8)) {
            props.load(reader);
        }
        var keys = new ArrayList<String>(props.stringPropertyNames());
        Collections.sort(keys);
        var bytes = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(bytes)) {
            for (var key : keys) {
                for (var text : List.of(key, props.getProperty(key))) {
                    var encoded = text.getBytes(StandardCharsets.UTF_8);
                    out.writeInt(encoded.length);
                    out.write(encoded);
                }
            }
        }
        if (!Arrays.equals(bytes.toByteArray(), Files.readAllBytes(Path.of(args[1]))))
            throw new AssertionError("public Java load/order differs on the synthetic fixture");
        System.out.println("PASS: Java loaded and sorted " + keys.size() + " synthetic properties exactly");
    }
}
