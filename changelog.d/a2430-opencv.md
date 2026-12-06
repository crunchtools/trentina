Added
OpenCV, which the gateway image compiles from source on every pull request, now also has its own image, quay.io/crunchtools/trentina-opencv, built once per release. Once a release publishes it, the gateway image copies it by digest and the pull-request check stops spending 6 to 7 minutes compiling it.
