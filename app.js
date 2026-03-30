console.time("node-loop");

const output = new Array(1000000);
for (let i = 0; i < 1000000; i++) {
  output[i] = "Line " + (i + 1);
}

console.timeEnd("node-loop");
