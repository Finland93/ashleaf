# SECURITY-REVIEW: no logging in the release build (rule 3).
# R8 removes the calls completely, including building their arguments.
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
    public static int println(...);
    public static java.lang.String getStackTraceString(java.lang.Throwable);
}

-assumenosideeffects class java.lang.Throwable {
    public void printStackTrace();
}

# Source file names and line numbers are dropped because -keepattributes is deliberately missing.
