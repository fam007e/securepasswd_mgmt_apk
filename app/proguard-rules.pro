# Keep classes and members instantiated or accessed via JNI
-keep class com.securepasswd.mgmt.PasswordEntry {
    <init>(...);
    *;
}
-keep class com.securepasswd.mgmt.SyncTombstone {
    <init>(...);
    *;
}
-keep class com.securepasswd.mgmt.SyncSnapshot {
    <init>(...);
    *;
}
-keep class com.securepasswd.mgmt.GpgKey {
    <init>(...);
    *;
}

# Keep all native methods in CoreInterop
-keepclassmembers class com.securepasswd.mgmt.CoreInterop {
    native <methods>;
}

# Fix R8 non-determinism
-keep class kotlinx.coroutines.CoroutineExceptionHandler
-keep class kotlinx.coroutines.internal.MainDispatcherFactory

# Reproducibility: Remove source file attributes that leak local paths
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
-keepattributes EnclosingMethod,InnerClasses,Signature,AnnotationDefault
