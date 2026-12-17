ThisBuild / scalaVersion := "3.10.1"

lazy val root = (project in file("."))
  .settings(
    name := "my-rapp",
    version := "0.1.0",
    // the Reality jar in lib/ is picked up as an unmanaged dependency; it brings every library the node needs
    Compile / mainClass := Some("MyRappApp"),
    // the test framework; everything else the tests use comes from the Reality jar
    libraryDependencies += "org.typelevel" %% "weaver-cats" % "0.13.1" % Test,
    testFrameworks += new TestFramework("weaver.framework.CatsEffect"),
    // the tests make real proofs: show their progress as it happens
    Test / logBuffered := false
  )
