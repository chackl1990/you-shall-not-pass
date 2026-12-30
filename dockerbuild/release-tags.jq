# Input is the paginated GitHub releases list. Only a published release
# matching the original event may move its channels, even on a rerun.
$event[0].release as $release
| add
| map(select(.draft == false and .prerelease == $release.prerelease))
| if $release.tag_name != $tag or (any(.[]; .id == $release.id and .tag_name == $tag) | not)
  then error("The published release or its channel changed")
  else . end
| map(.tag_name | select(test("^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$"))
      | ltrimstr("v") | split(".") | map(tonumber))
| ($tag | ltrimstr("v") | split(".") | map(tonumber)) as $version
| map(select(. > $version)) as $newer
| ($version | join(".")),
  (if $release.prerelease then
     if $newer == [] then "prerelease" else empty end
   else
     (2,1,0) as $length
     | $version[:$length] as $prefix
     | select(all($newer[]; .[:$length] != $prefix))
     | if $length == 0 then "latest" else $prefix | join(".") end
   end)
